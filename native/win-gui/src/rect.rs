//! Screen rectangles and DXGI dirty-rect normalization (pure, unit-tested on any host).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl Rect {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({ "x": self.x, "y": self.y, "width": self.width, "height": self.height })
    }
}

/// Clamp raw `(left, top, right, bottom)` rectangles to the screen, drop empty ones and
/// coalesce into a single bounding box when there are more than `max_rects`.
pub fn normalize_dirty_rects(raw: &[(i32, i32, i32, i32)], screen_w: i32, screen_h: i32, max_rects: usize) -> Vec<Rect> {
    let mut out: Vec<Rect> = Vec::new();
    for &(left, top, right, bottom) in raw {
        let l = left.clamp(0, screen_w.max(0));
        let t = top.clamp(0, screen_h.max(0));
        let r = right.clamp(0, screen_w.max(0));
        let b = bottom.clamp(0, screen_h.max(0));
        if r <= l || b <= t {
            continue;
        }
        let rect = Rect { x: l, y: t, width: r - l, height: b - t };
        if !out.contains(&rect) {
            out.push(rect);
        }
    }
    if max_rects == 0 || out.len() <= max_rects {
        return out;
    }
    let mut min_x = i32::MAX;
    let mut min_y = i32::MAX;
    let mut max_x = i32::MIN;
    let mut max_y = i32::MIN;
    for r in &out {
        min_x = min_x.min(r.x);
        min_y = min_y.min(r.y);
        max_x = max_x.max(r.x + r.width);
        max_y = max_y.max(r.y + r.height);
    }
    vec![Rect { x: min_x, y: min_y, width: max_x - min_x, height: max_y - min_y }]
}

pub fn rects_json(rects: &[Rect]) -> serde_json::Value {
    serde_json::Value::Array(rects.iter().map(|r| r.to_json()).collect())
}

/// Upper bound on privacy redaction rectangles accepted from one capture request.
pub const MAX_REDACT_RECTS: usize = 256;

fn json_i32(value: &serde_json::Value) -> Option<i32> {
    if let Some(n) = value.as_i64() {
        return i32::try_from(n).ok();
    }
    let f = value.as_f64()?;
    if !f.is_finite() {
        return None;
    }
    let rounded = f.round();
    if rounded < i32::MIN as f64 || rounded > i32::MAX as f64 {
        return None;
    }
    Some(rounded as i32)
}

/// Parse `redactRects: [{x, y, w, h}]` (screen pixels) into raw `(left, top, right, bottom)`
/// rectangles. `width`/`height` are also accepted as aliases for `w`/`h`. Entries with missing
/// or non-finite geometry are ignored; the count is capped at [`MAX_REDACT_RECTS`].
#[cfg_attr(all(not(windows), not(test)), allow(dead_code))]
pub fn parse_redact_rects(value: &serde_json::Value) -> Vec<(i32, i32, i32, i32)> {
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items.iter().take(MAX_REDACT_RECTS) {
        let Some(obj) = item.as_object() else { continue };
        let x = obj.get("x").and_then(json_i32);
        let y = obj.get("y").and_then(json_i32);
        let w = obj.get("w").or_else(|| obj.get("width")).and_then(json_i32);
        let h = obj.get("h").or_else(|| obj.get("height")).and_then(json_i32);
        let (Some(x), Some(y), Some(w), Some(h)) = (x, y, w, h) else { continue };
        if w <= 0 || h <= 0 {
            continue;
        }
        let right = x.saturating_add(w);
        let bottom = y.saturating_add(h);
        out.push((x, y, right, bottom));
    }
    out
}

/// Clamp redaction rectangles to the frame and drop empty ones (pure, host-tested).
#[cfg_attr(all(not(windows), not(test)), allow(dead_code))]
pub fn normalize_redact_rects(raw: &[(i32, i32, i32, i32)], screen_w: i32, screen_h: i32) -> Vec<Rect> {
    let mut out: Vec<Rect> = Vec::new();
    for &(left, top, right, bottom) in raw {
        let l = left.clamp(0, screen_w.max(0));
        let t = top.clamp(0, screen_h.max(0));
        let r = right.clamp(0, screen_w.max(0));
        let b = bottom.clamp(0, screen_h.max(0));
        if r <= l || b <= t {
            continue;
        }
        let rect = Rect { x: l, y: t, width: r - l, height: b - t };
        if !out.contains(&rect) {
            out.push(rect);
        }
    }
    out
}

/// Paint solid opaque black (BGRA 0,0,0,255) over every clamped rectangle in place. Returns the
/// number of pixels overwritten; pixels outside every rectangle are left byte-for-byte intact.
#[cfg_attr(all(not(windows), not(test)), allow(dead_code))]
pub fn paint_redaction_rects(pixels: &mut [u8], width: u32, height: u32, rects: &[Rect]) -> usize {
    let w = width as i32;
    let h = height as i32;
    let needed = (width as usize).saturating_mul(height as usize).saturating_mul(4);
    if w <= 0 || h <= 0 || pixels.len() < needed {
        return 0;
    }
    let mut painted = 0usize;
    for r in rects {
        let l = r.x.clamp(0, w);
        let t = r.y.clamp(0, h);
        let rr = r.x.saturating_add(r.width).clamp(0, w);
        let bb = r.y.saturating_add(r.height).clamp(0, h);
        if rr <= l || bb <= t {
            continue;
        }
        for y in t..bb {
            let row = (y as usize) * (width as usize) * 4;
            for x in l..rr {
                let o = row + (x as usize) * 4;
                pixels[o] = 0;
                pixels[o + 1] = 0;
                pixels[o + 2] = 0;
                pixels[o + 3] = 255;
                painted += 1;
            }
        }
    }
    painted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamps_and_drops_empty_rects() {
        let out = normalize_dirty_rects(&[(-10, -5, 100, 50), (200, 200, 200, 210), (90, 90, 500, 500), (0, 0, 999, 10)], 120, 80, 64);
        assert_eq!(out, vec![
            Rect { x: 0, y: 0, width: 100, height: 50 },
            Rect { x: 0, y: 0, width: 120, height: 10 },
        ]);
    }

    #[test]
    fn coalesces_beyond_max_rects() {
        let raw: Vec<(i32, i32, i32, i32)> = (0..5).map(|i| (i * 10, i * 10, i * 10 + 5, i * 10 + 5)).collect();
        let out = normalize_dirty_rects(&raw, 200, 200, 2);
        assert_eq!(out, vec![Rect { x: 0, y: 0, width: 45, height: 45 }]);
    }

    #[test]
    fn dedupes_identical_rects() {
        let out = normalize_dirty_rects(&[(0, 0, 10, 10), (0, 0, 10, 10)], 100, 100, 64);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn parses_redact_rects_with_w_h_and_width_height_aliases() {
        let raw = parse_redact_rects(&serde_json::json!([
            { "x": 10, "y": 20, "w": 30, "h": 40 },
            { "x": 1.4, "y": 2.6, "width": 5, "height": 6 },
            { "x": 0, "y": 0, "w": 0, "h": 10 },
            { "x": "bad", "y": 0, "w": 1, "h": 1 }
        ]));
        assert_eq!(raw, vec![(10, 20, 40, 60), (1, 3, 6, 9)]);
        assert!(parse_redact_rects(&serde_json::json!({})).is_empty());
    }

    #[test]
    fn redact_rect_clamping_drops_offscreen_and_empty_rects() {
        let out = normalize_redact_rects(&[(-20, -10, 30, 40), (5, 5, 5, 9), (90, 70, 500, 500)], 100, 80);
        assert_eq!(out, vec![
            Rect { x: 0, y: 0, width: 30, height: 40 },
            Rect { x: 90, y: 70, width: 10, height: 10 },
        ]);
        // Fully off-screen and zero-width rectangles are dropped entirely.
        let dropped = normalize_redact_rects(&[(-50, -50, -10, -10), (5, 5, 5, 30), (110, 0, 130, 10)], 100, 80);
        assert!(dropped.is_empty());
    }

    #[test]
    fn paint_redaction_overwrites_only_the_exact_box_to_opaque_black() {
        let (w, h) = (8u32, 6u32);
        // Fill the frame with a non-black pattern (B, G, R, A).
        let mut pixels: Vec<u8> = (0..(w * h)).flat_map(|i| [(i % 200) as u8 + 1, 90, 200, 255]).collect();
        let before = pixels.clone();
        let rects = normalize_redact_rects(&[(2, 1, 5, 4)], w as i32, h as i32);
        let painted = paint_redaction_rects(&mut pixels, w, h, &rects);
        assert_eq!(painted, 9);
        for y in 0..h {
            for x in 0..w {
                let o = ((y * w + x) * 4) as usize;
                let inside = (2..5).contains(&x) && (1..4).contains(&y);
                if inside {
                    assert_eq!(&pixels[o..o + 4], &[0, 0, 0, 255], "pixel ({x},{y}) must be opaque black");
                } else {
                    assert_eq!(&pixels[o..o + 4], &before[o..o + 4], "pixel ({x},{y}) outside the box must stay intact");
                }
            }
        }
    }

    #[test]
    fn paint_redaction_clamps_boxes_and_tolerates_short_buffers() {
        let (w, h) = (4u32, 4u32);
        let mut pixels = vec![9u8; (w * h * 4) as usize];
        let rects = vec![Rect { x: -2, y: -2, width: 4, height: 4 }, Rect { x: 3, y: 3, width: 50, height: 50 }];
        let painted = paint_redaction_rects(&mut pixels, w, h, &rects);
        assert_eq!(painted, 4 + 1);
        // Top-left 2x2 box and the single bottom-right pixel are black; the rest stays untouched.
        let is_black = |x: usize, y: usize| &pixels[(y * 4 + x) * 4..(y * 4 + x) * 4 + 4] == [0, 0, 0, 255];
        assert!(is_black(0, 0) && is_black(1, 0) && is_black(0, 1) && is_black(1, 1));
        assert!(is_black(3, 3));
        assert!(!is_black(2, 2));
        // A buffer shorter than the frame is never indexed out of bounds.
        let mut short = vec![1u8; 8];
        assert_eq!(paint_redaction_rects(&mut short, w, h, &rects), 0);
    }
}

