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
}

