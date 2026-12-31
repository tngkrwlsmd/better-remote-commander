//! Pure-Rust software rasterizer for the persistent AI cursor overlay and click ripple.
//!
//! The overlay uploads [`Frame`] buffers (32-bit **premultiplied** RGBA, top-down) with
//! `UpdateLayeredWindow(ULW_ALPHA)`, so the cursor has real per-pixel alpha instead of a GDI
//! color key: rounded modern arrow, crisp white border, vertical teal gradient, soft Gaussian
//! drop shadow, a subtle radial glow halo around the tip and a silky expanding click ripple.
//!
//! Every pixel is filtered with a 4×4 supersample grid (16 sub-samples) and analytic SDF
//! coverage for shape edges. The module is OS-independent: it is unit-tested on every platform
//! and the `cursor_preview` example renders the preview sheet from the exact same generator.
//!
//! All geometry below is expressed in logical (96 dpi) pixels relative to the pointer hotspot
//! and scaled by the DPI scale factor when rasterized.

/// Logical (96 dpi) square canvas of the cursor window.
pub const CANVAS_LOGICAL: f32 = 72.0;
/// Logical position of the pointer hotspot inside the cursor canvas. The white tip apex sits
/// exactly on this point.
pub const HOTSPOT_LOGICAL: (f32, f32) = (30.0, 28.0);
/// Logical square canvas of the standalone click-ripple fallback window.
pub const RIPPLE_CANVAS_LOGICAL: f32 = 56.0;

/// Click ripple lifetime in milliseconds.
pub const RIPPLE_TTL_MS: u64 = 280;
/// Click ripple ring radius at the start / end of the animation (logical px).
pub const RIPPLE_START_RADIUS: f32 = 7.0;
pub const RIPPLE_END_RADIUS: f32 = 23.0;
/// Peak alpha of the ripple ring at `t = 0` (fades to 0 at `t = 1`).
pub const RIPPLE_ALPHA: f32 = 0.65;
/// Full stroke thickness of the ripple ring (logical px).
const RIPPLE_THICKNESS: f32 = 2.2;

/// 4×4 = 16 sub-samples per device pixel (4× supersampling).
const SUPERSAMPLE: usize = 4;

// --- arrow geometry (logical px, before the tip is pinned to the hotspot) -------------

/// Sharp outline of the modern pointer (clockwise on screen): tip, heel, notch, tail, wing.
const ARROW_BASE: [(f32, f32); 7] = [
    (0.0, 0.0),      // tip
    (0.0, 18.6),     // heel bottom-left
    (4.55, 14.3),    // notch inner-left (reflex, stays sharp)
    (7.55, 22.3),    // tail bottom-left
    (12.42, 20.47),  // tail bottom-right
    (9.42, 12.47),   // notch inner-right (reflex, stays sharp)
    (14.4, 12.47),   // right wing corner
];
/// Fillet radius of each sharp vertex for the white outer silhouette (0 = sharp notch).
const ARROW_OUTER_RADII: [f32; 7] = [1.8, 2.1, 0.0, 1.8, 1.8, 0.0, 2.1];
/// White border width between the outer silhouette and the teal fill (logical px).
pub const BORDER_WIDTH: f32 = 1.5;
/// Teal fill gradient top / bottom colour (`#22a59b` → `#16746d`; brand teal sits between).
pub const TEAL_TOP_RGB: (u8, u8, u8) = (0x22, 0xA5, 0x9B);
pub const TEAL_BOTTOM_RGB: (u8, u8, u8) = (0x16, 0x74, 0x6D);
/// Logical y range (relative to the hotspot) the teal gradient spans.
const GRADIENT_TOP: f32 = 1.3;
const GRADIENT_BOTTOM: f32 = 18.2;

// --- drop shadow ---------------------------------------------------------------------

/// Shadow offset down-right of the arrow silhouette (logical px).
const SHADOW_OFFSET: (f32, f32) = (1.6, 2.4);
/// Gaussian blur sigma of the shadow (logical px).
const SHADOW_SIGMA: f32 = 2.6;
/// Peak opacity of the blurred shadow.
const SHADOW_ALPHA: f32 = 0.42;

// --- idle glow halo ------------------------------------------------------------------

const HALO_RADIUS: f32 = 15.0;
const HALO_WIDTH: f32 = 2.8;
const HALO_PEAK: f32 = 0.23;
const HALO_FILL: f32 = 0.04;
/// Glow ring opacity ceiling.
const HALO_MAX: f32 = 0.28;
/// The halo is exactly zero beyond this radius (logical px).
const HALO_OUTER: f32 = 22.0;
const HALO_RGB: (u8, u8, u8) = (0x2B, 0xB8, 0xAD);

// --- click ripple --------------------------------------------------------------------

const RIPPLE_RGB: (u8, u8, u8) = (0x27, 0xB3, 0xA8);

// ---------------------------------------------------------------------------
// Public frame + metrics types
// ---------------------------------------------------------------------------

/// Rasterized overlay frame: premultiplied RGBA, top-down, row-major.
///
/// The premultiplied invariant `r <= a && g <= a && b <= a` holds for every pixel; the Windows
/// overlay copies it into a 32bpp top-down DIB as BGRA and blends with `AC_SRC_ALPHA`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    /// Pointer hotspot relative to the frame's top-left corner, in device pixels.
    pub hotspot: (i32, i32),
    pub pixels: Vec<u8>,
}

impl Frame {
    /// RGBA (premultiplied) of one pixel.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn pixel(&self, x: u32, y: u32) -> [u8; 4] {
        let i = ((y * self.width + x) * 4) as usize;
        [self.pixels[i], self.pixels[i + 1], self.pixels[i + 2], self.pixels[i + 3]]
    }

    /// Copy of the pixels in BGRA byte order (what a 32bpp `BI_RGB` DIB expects in memory).
    pub fn to_bgra(&self) -> Vec<u8> {
        let mut out = vec![0u8; self.pixels.len()];
        for (src, dst) in self.pixels.chunks_exact(4).zip(out.chunks_exact_mut(4)) {
            dst[0] = src[2];
            dst[1] = src[1];
            dst[2] = src[0];
            dst[3] = src[3];
        }
        out
    }

    /// Composite this premultiplied frame over an opaque RGB background (for previews).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn composite_over(&self, bg: [u8; 3]) -> Vec<u8> {
        let mut out = vec![0u8; (self.width * self.height * 3) as usize];
        for (i, px) in self.pixels.chunks_exact(4).enumerate() {
            let a = px[3] as f32 / 255.0;
            let inv = 1.0 - a;
            for c in 0..3 {
                let value = px[c] as f32 + bg[c] as f32 * inv;
                out[i * 3 + c] = value.round().clamp(0.0, 255.0) as u8;
            }
        }
        out
    }
}

fn sanitize_scale(scale: f32) -> f32 {
    if scale.is_finite() && scale > 0.1 {
        scale
    } else {
        1.0
    }
}

/// Device-pixel cursor canvas metrics at `scale`: `(width, height, hotspot_x, hotspot_y)`.
pub fn cursor_metrics(scale: f32) -> (u32, u32, i32, i32) {
    let s = sanitize_scale(scale);
    let width = (CANVAS_LOGICAL * s).round().max(1.0) as u32;
    let hx = (HOTSPOT_LOGICAL.0 * s).round() as i32;
    let hy = (HOTSPOT_LOGICAL.1 * s).round() as i32;
    (width, width, hx, hy)
}

/// Device-pixel standalone ripple canvas metrics: `(width, height, hotspot_x, hotspot_y)`.
pub fn ripple_metrics(scale: f32) -> (u32, u32, i32, i32) {
    let s = sanitize_scale(scale);
    let size = (RIPPLE_CANVAS_LOGICAL * s).round().max(1.0) as u32;
    let half = (size / 2) as i32;
    (size, size, half, half)
}

// ---------------------------------------------------------------------------
// Animation curves + radial profiles (pure, unit-tested)
// ---------------------------------------------------------------------------

/// Cubic ease-out: fast start, gentle arrival (`1 - (1 - t)^3`).
pub fn ease_out_cubic(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    1.0 - (1.0 - t).powi(3)
}

/// Ripple ring radius at normalised progress `t` (logical px): starts at
/// [`RIPPLE_START_RADIUS`] and eases out to [`RIPPLE_END_RADIUS`].
pub fn ripple_radius(t: f32) -> f32 {
    RIPPLE_START_RADIUS + (RIPPLE_END_RADIUS - RIPPLE_START_RADIUS) * ease_out_cubic(t)
}

/// Ripple ring opacity at `t`: starts at [`RIPPLE_ALPHA`] and fades smoothly to 0.
pub fn ripple_alpha(t: f32) -> f32 {
    RIPPLE_ALPHA * (1.0 - ease_out_cubic(t))
}

/// Soft radial glow halo opacity at logical distance `r` from the hotspot.
pub fn halo_alpha(r: f32) -> f32 {
    if r < 0.0 || r >= HALO_OUTER {
        return 0.0;
    }
    let ring = (-((r - HALO_RADIUS) / HALO_WIDTH).powi(2)).exp() * HALO_PEAK;
    let fill = (1.0 - (r / HALO_RADIUS).min(1.0)).powi(2) * HALO_FILL;
    (ring + fill).min(HALO_MAX)
}

/// Soft-edged radial coverage of the ripple ring at logical distance `r`.
pub fn ripple_coverage(r: f32, ring_radius: f32) -> f32 {
    let d = (r - ring_radius).abs();
    let half = RIPPLE_THICKNESS * 0.5;
    let soft = 0.45;
    let inner = half - soft;
    if d <= inner {
        1.0
    } else if d >= half {
        0.0
    } else {
        1.0 - (d - inner) / soft
    }
}

// ---------------------------------------------------------------------------
// SDF geometry
// ---------------------------------------------------------------------------

fn unit(v: (f32, f32)) -> (f32, f32) {
    let len = (v.0 * v.0 + v.1 * v.1).sqrt();
    if len > 1e-6 {
        (v.0 / len, v.1 / len)
    } else {
        (0.0, 0.0)
    }
}

/// Offset from the raw polygon tip vertex to the apex of its rounded corner of `radius`.
/// `apex = A + bisector * radius * (1 / sin(half_angle) - 1)`.
fn tip_offset(base: &[(f32, f32)], radius: f32) -> (f32, f32) {
    let a = base[0];
    let b = base[1];
    let g = base[base.len() - 1];
    let u = unit((b.0 - a.0, b.1 - a.1));
    let v = unit((g.0 - a.0, g.1 - a.1));
    let bis = unit((u.0 + v.0, u.1 + v.1));
    let cos_half = (u.0 * bis.0 + u.1 * bis.1).clamp(-1.0, 1.0);
    let sin_half = (1.0 - cos_half * cos_half).max(1e-6).sqrt();
    let dist = radius * (1.0 / sin_half - 1.0);
    (bis.0 * dist, bis.1 * dist)
}

/// Signed distance to a closed polygon (negative inside).
fn sd_polygon(p: (f32, f32), verts: &[(f32, f32)]) -> f32 {
    let n = verts.len();
    let mut best = f32::MAX;
    let mut inside = false;
    for i in 0..n {
        let a = verts[i];
        let b = verts[(i + 1) % n];
        let ex = b.0 - a.0;
        let ey = b.1 - a.1;
        let wx = p.0 - a.0;
        let wy = p.1 - a.1;
        let len2 = ex * ex + ey * ey;
        let t = if len2 > 1e-9 { ((wx * ex + wy * ey) / len2).clamp(0.0, 1.0) } else { 0.0 };
        let qx = a.0 + ex * t;
        let qy = a.1 + ey * t;
        let dx = p.0 - qx;
        let dy = p.1 - qy;
        let dist = (dx * dx + dy * dy).sqrt();
        if dist < best {
            best = dist;
        }
        if (a.1 > p.1) != (b.1 > p.1) {
            let cross_x = a.0 + (p.1 - a.1) * ex / ey;
            if p.0 < cross_x {
                inside = !inside;
            }
        }
    }
    if inside {
        -best
    } else {
        best
    }
}

fn polygon_area2(verts: &[(f32, f32)]) -> f32 {
    let n = verts.len();
    let mut sum = 0.0f32;
    for i in 0..n {
        let a = verts[i];
        let b = verts[(i + 1) % n];
        sum += a.0 * b.1 - b.0 * a.1;
    }
    sum
}

/// Inward offset of a simple polygon by `dist`: every edge is shifted inward and the new
/// vertices are the intersections of adjacent shifted edges.
fn inset_polygon(verts: &[(f32, f32)], dist: f32) -> Vec<(f32, f32)> {
    let n = verts.len();
    let clockwise = polygon_area2(verts) < 0.0;
    let mut shifted = Vec::with_capacity(n);
    let mut dirs = Vec::with_capacity(n);
    for i in 0..n {
        let a = verts[i];
        let b = verts[(i + 1) % n];
        let dir = unit((b.0 - a.0, b.1 - a.1));
        // Screen coordinates (y down): for a clockwise polygon the interior is to the left of
        // the edge, i.e. the inward normal is (dy, -dx).
        let nrm = if clockwise { (dir.1, -dir.0) } else { (-dir.1, dir.0) };
        shifted.push((a.0 + nrm.0 * dist, a.1 + nrm.1 * dist));
        dirs.push(dir);
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let prev = (i + n - 1) % n;
        let p1 = shifted[prev];
        let d1 = dirs[prev];
        let p2 = shifted[i];
        let d2 = dirs[i];
        let det = d1.0 * d2.1 - d1.1 * d2.0;
        if det.abs() < 1e-6 {
            out.push(p2);
        } else {
            let t = ((p2.0 - p1.0) * d2.1 - (p2.1 - p1.1) * d2.0) / det;
            out.push((p1.0 + d1.0 * t, p1.1 + d1.1 * t));
        }
    }
    out
}

/// Round the convex corners of a polygon: every convex vertex with a positive radius
/// `radii[i]` is replaced by a tangent fillet arc (sampled as a fine polyline). Reflex
/// vertices (the pointer notches) and zero-radius vertices stay sharp.
fn rounded_outline(verts: &[(f32, f32)], radii: &[f32]) -> Vec<(f32, f32)> {
    let n = verts.len();
    let clockwise = polygon_area2(verts) < 0.0;
    let mut e_prev = vec![(0.0f32, 0.0f32); n];
    let mut e_next = vec![(0.0f32, 0.0f32); n];
    let mut convex = vec![false; n];
    let mut sin_half = vec![0.0f32; n];
    let mut tan_half = vec![0.0f32; n];
    let mut tangent = vec![0.0f32; n];
    for i in 0..n {
        let prev = verts[(i + n - 1) % n];
        let cur = verts[i];
        let next = verts[(i + 1) % n];
        e_prev[i] = unit((cur.0 - prev.0, cur.1 - prev.1));
        e_next[i] = unit((next.0 - cur.0, next.1 - cur.1));
        let cross = e_prev[i].0 * e_next[i].1 - e_prev[i].1 * e_next[i].0;
        let is_convex = if clockwise { cross < -1e-6 } else { cross > 1e-6 };
        convex[i] = is_convex;
        // Interior angle between -e_prev and e_next.
        let cos_theta = (-e_prev[i].0 * e_next[i].0 - e_prev[i].1 * e_next[i].1).clamp(-1.0, 1.0);
        let half = cos_theta.acos() * 0.5;
        sin_half[i] = half.sin().max(1e-4);
        tan_half[i] = half.tan().max(1e-4);
        if is_convex && radii[i] > 0.01 {
            tangent[i] = radii[i] / tan_half[i];
        }
    }
    // Keep tangent points from overlapping on any edge: t_i + t_{i+1} <= 0.9 * edge length.
    for _ in 0..6 {
        for i in 0..n {
            let j = (i + 1) % n;
            let a = verts[i];
            let b = verts[j];
            let len = ((b.0 - a.0).powi(2) + (b.1 - a.1).powi(2)).sqrt();
            let max_t = 0.9 * len;
            let sum = tangent[i] + tangent[j];
            if sum > max_t && sum > 1e-6 {
                let scale = max_t / sum;
                tangent[i] *= scale;
                tangent[j] *= scale;
            }
        }
    }
    let mut out: Vec<(f32, f32)> = Vec::with_capacity(n * 6);
    for i in 0..n {
        let cur = verts[i];
        if !convex[i] || tangent[i] <= 0.01 {
            out.push(cur);
            continue;
        }
        let radius = tangent[i] * tan_half[i];
        let bis = unit((e_next[i].0 - e_prev[i].0, e_next[i].1 - e_prev[i].1));
        let center = (cur.0 + bis.0 * radius / sin_half[i], cur.1 + bis.1 * radius / sin_half[i]);
        let a = (cur.0 - e_prev[i].0 * tangent[i], cur.1 - e_prev[i].1 * tangent[i]);
        let b = (cur.0 + e_next[i].0 * tangent[i], cur.1 + e_next[i].1 * tangent[i]);
        let ang_a = (a.1 - center.1).atan2(a.0 - center.0);
        let ang_b = (b.1 - center.1).atan2(b.0 - center.0);
        let mut delta = ang_b - ang_a;
        let tau = std::f32::consts::TAU;
        while delta > std::f32::consts::PI {
            delta -= tau;
        }
        while delta < -std::f32::consts::PI {
            delta += tau;
        }
        // ~7.5° arc chords (max chord error < 0.005 logical px); an even step count samples
        // the exact corner apex (midpoint) so the tip can be pinned precisely to the hotspot.
        let mut steps = ((delta.abs() / (std::f32::consts::PI / 24.0)).ceil() as usize).max(2);
        if steps % 2 == 1 {
            steps += 1;
        }
        for k in 0..=steps {
            let ang = ang_a + delta * (k as f32 / steps as f32);
            out.push((center.0 + radius * ang.cos(), center.1 + radius * ang.sin()));
        }
    }
    out
}

/// Arrow geometry pinned so the rounded **outer** (white border) tip apex sits on `(0, 0)`,
/// the pointer hotspot, in logical coordinates relative to the hotspot.
struct ArrowGeometry {
    /// White outer silhouette (rounded polyline).
    outer: Vec<(f32, f32)>,
    /// Teal fill outline = outer silhouette inset by [`BORDER_WIDTH`] (rounded polyline).
    inner: Vec<(f32, f32)>,
}

impl ArrowGeometry {
    fn new() -> Self {
        // Shift everything so the rounded outer tip apex lands exactly on the hotspot.
        let shift = tip_offset(&ARROW_BASE, ARROW_OUTER_RADII[0]);
        let translate = |points: Vec<(f32, f32)>| -> Vec<(f32, f32)> {
            points.into_iter().map(|(x, y)| (x - shift.0, y - shift.1)).collect()
        };
        let outer = translate(rounded_outline(&ARROW_BASE, &ARROW_OUTER_RADII));
        let inner_base = inset_polygon(&ARROW_BASE, BORDER_WIDTH);
        let inner_radii: Vec<f32> = ARROW_OUTER_RADII.iter().map(|r| (r - BORDER_WIDTH).max(0.0)).collect();
        let inner = translate(rounded_outline(&inner_base, &inner_radii));
        Self { outer, inner }
    }

    /// Signed distance to the white outer silhouette (logical px, negative inside).
    fn outer_sd(&self, lx: f32, ly: f32) -> f32 {
        sd_polygon((lx, ly), &self.outer)
    }

    /// Signed distance to the teal fill (logical px, negative inside).
    fn inner_sd(&self, lx: f32, ly: f32) -> f32 {
        sd_polygon((lx, ly), &self.inner)
    }
}

// ---------------------------------------------------------------------------
// Rasterizer
// ---------------------------------------------------------------------------

/// Pre-rendered cursor rasterizer for one DPI scale. The idle cursor (shadow + halo + arrow) is
/// rendered once; animating frames only re-composite the ripple ring over that cached base.
pub struct CursorRasterizer {
    scale: f32,
    width: u32,
    height: u32,
    hotspot: (i32, i32),
    geometry: ArrowGeometry,
    shadow_alpha: Vec<f32>,
    base: Frame,
}

impl CursorRasterizer {
    /// Build the rasterizer and render the idle cursor frame at `scale` (1.0 = 96 dpi).
    pub fn new(scale: f32) -> Self {
        let scale = sanitize_scale(scale);
        let (width, height, hx, hy) = cursor_metrics(scale);
        let hotspot = (hx, hy);
        let geometry = ArrowGeometry::new();

        // 1) Blurred drop shadow: outer silhouette coverage shifted down-right, then Gaussian.
        let w = width as usize;
        let h = height as usize;
        let mut silhouette = vec![0.0f32; w * h];
        for py in 0..h {
            for px in 0..w {
                let lx = (px as f32 + 0.5 - hx as f32) / scale;
                let ly = (py as f32 + 0.5 - hy as f32) / scale;
                let sd = geometry.outer_sd(lx - SHADOW_OFFSET.0, ly - SHADOW_OFFSET.1) * scale;
                silhouette[py * w + px] = (0.5 - sd).clamp(0.0, 1.0);
            }
        }
        let blurred = gaussian_blur(&silhouette, w, h, SHADOW_SIGMA * scale);
        let shadow_alpha: Vec<f32> = blurred.into_iter().map(|v| (v * SHADOW_ALPHA).clamp(0.0, 1.0)).collect();

        let pixels = render_base(scale, width, height, hotspot, &geometry, &shadow_alpha);
        let base = Frame { width, height, hotspot, pixels };
        Self { scale, width, height, hotspot, geometry, shadow_alpha, base }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn width(&self) -> u32 {
        self.width
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn hotspot(&self) -> (i32, i32) {
        self.hotspot
    }

    /// The cached idle cursor frame (no click ripple).
    pub fn base_frame(&self) -> &Frame {
        &self.base
    }

    /// Frame with the click ripple at normalised progress `t` (`0..=1`); `None` returns the idle
    /// frame. `t <= 0` is the ring at its start radius at full opacity, `t >= 1` is the idle frame.
    pub fn frame(&self, ripple: Option<f32>) -> Frame {
        match ripple {
            Some(t) if t > 0.0 && t < 1.0 => composite_ripple(
                &self.base,
                self.hotspot,
                self.scale,
                ripple_radius(t),
                ripple_alpha(t),
            ),
            _ => self.base.clone(),
        }
    }

    /// Signed distance to the white outer silhouette at logical offset `(lx, ly)` from the
    /// hotspot (negative inside). Unit-tested for hotspot alignment.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn outer_signed_distance(&self, lx: f32, ly: f32) -> f32 {
        self.geometry.outer_sd(lx, ly)
    }

    /// Signed distance to the teal fill at logical offset `(lx, ly)` from the hotspot.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn inner_signed_distance(&self, lx: f32, ly: f32) -> f32 {
        self.geometry.inner_sd(lx, ly)
    }

    /// Blurred drop-shadow opacity of a device pixel (unit-tested for smoothness).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn shadow_alpha_at(&self, x: u32, y: u32) -> f32 {
        if x >= self.width || y >= self.height {
            return 0.0;
        }
        self.shadow_alpha[(y * self.width + x) as usize]
    }
}

/// Standalone click-ripple frame (used by the fallback ripple window when the persistent cursor
/// overlay is not shown): transparent canvas with only the animated ring around the hotspot.
pub fn render_ripple_frame(scale: f32, t: f32) -> Frame {
    let scale = sanitize_scale(scale);
    let (width, height, hx, hy) = ripple_metrics(scale);
    let empty = Frame { width, height, hotspot: (hx, hy), pixels: vec![0u8; (width * height * 4) as usize] };
    if t <= 0.0 || t >= 1.0 {
        return empty;
    }
    composite_ripple(&empty, (hx, hy), scale, ripple_radius(t), ripple_alpha(t))
}

// ---------------------------------------------------------------------------
// Pixel math
// ---------------------------------------------------------------------------

/// Porter-Duff source-over on premultiplied float RGBA (`sr, sg, sb` are already multiplied by
/// `sa`).
#[inline]
#[allow(clippy::too_many_arguments)]
fn over(dr: &mut f32, dg: &mut f32, db: &mut f32, da: &mut f32, sr: f32, sg: f32, sb: f32, sa: f32) {
    let inv = 1.0 - sa;
    *dr = sr + *dr * inv;
    *dg = sg + *dg * inv;
    *db = sb + *db * inv;
    *da = sa + *da * inv;
}

/// Quantize float premultiplied RGBA to bytes, enforcing `r, g, b <= a`.
fn quantize_premul(r: f32, g: f32, b: f32, a: f32) -> [u8; 4] {
    let aq = (a.clamp(0.0, 1.0) * 255.0).round() as u8;
    let ceiling = aq as f32;
    let rq = (r.clamp(0.0, 1.0) * 255.0).round().min(ceiling) as u8;
    let gq = (g.clamp(0.0, 1.0) * 255.0).round().min(ceiling) as u8;
    let bq = (b.clamp(0.0, 1.0) * 255.0).round().min(ceiling) as u8;
    [rq, gq, bq, aq]
}

fn gaussian_kernel(sigma: f32) -> Vec<f32> {
    let radius = (sigma * 3.0).ceil().max(1.0) as i32;
    let mut kernel = Vec::with_capacity((radius * 2 + 1) as usize);
    let mut sum = 0.0f32;
    for i in -radius..=radius {
        let w = (-0.5 * (i as f32 / sigma).powi(2)).exp();
        kernel.push(w);
        sum += w;
    }
    for w in &mut kernel {
        *w /= sum;
    }
    kernel
}

/// Separable Gaussian blur over a single-channel float mask.
fn gaussian_blur(mask: &[f32], width: usize, height: usize, sigma: f32) -> Vec<f32> {
    let kernel = gaussian_kernel(sigma);
    let radius = (kernel.len() / 2) as i32;
    let mut tmp = vec![0.0f32; mask.len()];
    for y in 0..height {
        let row = &mask[y * width..(y + 1) * width];
        for x in 0..width {
            let mut acc = 0.0f32;
            for (i, &k) in kernel.iter().enumerate() {
                let sx = x as i32 + i as i32 - radius;
                if sx >= 0 && sx < width as i32 {
                    acc += row[sx as usize] * k;
                }
            }
            tmp[y * width + x] = acc;
        }
    }
    let mut out = vec![0.0f32; mask.len()];
    for y in 0..height {
        for x in 0..width {
            let mut acc = 0.0f32;
            for (i, &k) in kernel.iter().enumerate() {
                let sy = y as i32 + i as i32 - radius;
                if sy >= 0 && sy < height as i32 {
                    acc += tmp[sy as usize * width + x] * k;
                }
            }
            out[y * width + x] = acc;
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn render_base(
    scale: f32,
    width: u32,
    height: u32,
    hotspot: (i32, i32),
    geometry: &ArrowGeometry,
    shadow_alpha: &[f32],
) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    let mut pixels = vec![0u8; w * h * 4];
    let step = 1.0 / SUPERSAMPLE as f32;
    let inv_samples = 1.0 / (SUPERSAMPLE * SUPERSAMPLE) as f32;
    let halo = [HALO_RGB.0 as f32 / 255.0, HALO_RGB.1 as f32 / 255.0, HALO_RGB.2 as f32 / 255.0];
    let teal_top = [TEAL_TOP_RGB.0 as f32 / 255.0, TEAL_TOP_RGB.1 as f32 / 255.0, TEAL_TOP_RGB.2 as f32 / 255.0];
    let teal_bottom = [
        TEAL_BOTTOM_RGB.0 as f32 / 255.0,
        TEAL_BOTTOM_RGB.1 as f32 / 255.0,
        TEAL_BOTTOM_RGB.2 as f32 / 255.0,
    ];
    let hx = hotspot.0 as f32;
    let hy = hotspot.1 as f32;

    for py in 0..h {
        for px in 0..w {
            let shadow = shadow_alpha[py * w + px];
            let mut acc = [0.0f32; 4];
            for sy in 0..SUPERSAMPLE {
                for sx in 0..SUPERSAMPLE {
                    let devx = px as f32 + (sx as f32 + 0.5) * step;
                    let devy = py as f32 + (sy as f32 + 0.5) * step;
                    let lx = (devx - hx) / scale;
                    let ly = (devy - hy) / scale;

                    // Layer 0: soft blurred drop shadow (premultiplied black).
                    let mut r = 0.0f32;
                    let mut g = 0.0f32;
                    let mut b = 0.0f32;
                    let mut a = shadow;

                    // Layer 1: subtle radial glow halo centered on the tip/hotspot.
                    let ha = halo_alpha((lx * lx + ly * ly).sqrt());
                    if ha > 0.0005 {
                        over(&mut r, &mut g, &mut b, &mut a, halo[0] * ha, halo[1] * ha, halo[2] * ha, ha);
                    }

                    // Layer 2 + 3: rounded arrow - white border silhouette, then teal gradient fill.
                    let sd_outer = geometry.outer_sd(lx, ly) * scale;
                    let cov_outer = (0.5 - sd_outer).clamp(0.0, 1.0);
                    if cov_outer > 0.0 {
                        over(&mut r, &mut g, &mut b, &mut a, cov_outer, cov_outer, cov_outer, cov_outer);
                        let sd_inner = geometry.inner_sd(lx, ly) * scale;
                        let cov_inner = (0.5 - sd_inner).clamp(0.0, 1.0);
                        if cov_inner > 0.0 {
                            let t = ((ly - GRADIENT_TOP) / (GRADIENT_BOTTOM - GRADIENT_TOP)).clamp(0.0, 1.0);
                            let cr = (teal_top[0] + (teal_bottom[0] - teal_top[0]) * t) * cov_inner;
                            let cg = (teal_top[1] + (teal_bottom[1] - teal_top[1]) * t) * cov_inner;
                            let cb = (teal_top[2] + (teal_bottom[2] - teal_top[2]) * t) * cov_inner;
                            over(&mut r, &mut g, &mut b, &mut a, cr, cg, cb, cov_inner);
                        }
                    }

                    acc[0] += r;
                    acc[1] += g;
                    acc[2] += b;
                    acc[3] += a;
                }
            }
            let q = quantize_premul(
                acc[0] * inv_samples,
                acc[1] * inv_samples,
                acc[2] * inv_samples,
                acc[3] * inv_samples,
            );
            let i = (py * w + px) * 4;
            pixels[i..i + 4].copy_from_slice(&q);
        }
    }
    pixels
}

/// Composite the animated ripple ring (radius `ring_radius` logical px, peak opacity
/// `ring_alpha`) over `base`. Supersampled 4×4 like the base frame.
fn composite_ripple(base: &Frame, hotspot: (i32, i32), scale: f32, ring_radius: f32, ring_alpha: f32) -> Frame {
    let mut pixels = base.pixels.clone();
    if ring_alpha <= 0.0 {
        return Frame { pixels, ..base.clone() };
    }
    let w = base.width as usize;
    let h = base.height as usize;
    let step = 1.0 / SUPERSAMPLE as f32;
    let inv_samples = 1.0 / (SUPERSAMPLE * SUPERSAMPLE) as f32;
    let hx = hotspot.0 as f32;
    let hy = hotspot.1 as f32;
    let cr = RIPPLE_RGB.0 as f32 / 255.0;
    let cg = RIPPLE_RGB.1 as f32 / 255.0;
    let cb = RIPPLE_RGB.2 as f32 / 255.0;
    // Outside radius + thickness + 1 logical px the ring coverage is exactly zero.
    let outer = ring_radius + RIPPLE_THICKNESS * 0.5 + 1.0;
    let inner = (ring_radius - RIPPLE_THICKNESS * 0.5 - 1.0).max(0.0);

    for py in 0..h {
        for px in 0..w {
            // Cheap per-pixel rejection by distance from the hotspot.
            let cx = (px as f32 + 0.5 - hx) / scale;
            let cy = (py as f32 + 0.5 - hy) / scale;
            let cdist = (cx * cx + cy * cy).sqrt();
            if cdist > outer + 1.5 || cdist < inner - 1.5 {
                continue;
            }
            let mut sum_r = 0.0f32;
            let mut sum_g = 0.0f32;
            let mut sum_b = 0.0f32;
            let mut sum_a = 0.0f32;
            for sy in 0..SUPERSAMPLE {
                for sx in 0..SUPERSAMPLE {
                    let devx = px as f32 + (sx as f32 + 0.5) * step;
                    let devy = py as f32 + (sy as f32 + 0.5) * step;
                    let lx = (devx - hx) / scale;
                    let ly = (devy - hy) / scale;
                    let r = (lx * lx + ly * ly).sqrt();
                    let a = ring_alpha * ripple_coverage(r, ring_radius);
                    if a > 0.0 {
                        sum_r += cr * a;
                        sum_g += cg * a;
                        sum_b += cb * a;
                        sum_a += a;
                    }
                }
            }
            if sum_a <= 0.0 {
                continue;
            }
            let (rr, rg, rb, ra) = (
                sum_r * inv_samples,
                sum_g * inv_samples,
                sum_b * inv_samples,
                sum_a * inv_samples,
            );
            let i = (py * w + px) * 4;
            let br = base.pixels[i] as f32 / 255.0;
            let bg = base.pixels[i + 1] as f32 / 255.0;
            let bb = base.pixels[i + 2] as f32 / 255.0;
            let ba = base.pixels[i + 3] as f32 / 255.0;
            let inv = 1.0 - ra;
            let q = quantize_premul(rr + br * inv, rg + bg * inv, rb + bb * inv, ra + ba * inv);
            pixels[i..i + 4].copy_from_slice(&q);
        }
    }
    Frame { width: base.width, height: base.height, hotspot: base.hotspot, pixels }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn max_alpha(frame: &Frame) -> u8 {
        frame.pixels.chunks_exact(4).map(|p| p[3]).max().unwrap_or(0)
    }

    fn pixel_at_logical(frame: &Frame, scale: f32, lx: f32, ly: f32) -> [u8; 4] {
        let x = (frame.hotspot.0 as f32 + lx * scale).floor() as u32;
        let y = (frame.hotspot.1 as f32 + ly * scale).floor() as u32;
        frame.pixel(x.min(frame.width - 1), y.min(frame.height - 1))
    }

    #[test]
    fn premultiplied_alpha_bounds_hold_for_every_frame() {
        for scale in [1.0f32, 1.25, 1.5, 2.0] {
            let rast = CursorRasterizer::new(scale);
            for ripple in [None, Some(0.0), Some(0.1), Some(0.25), Some(0.5), Some(0.9)] {
                let frame = rast.frame(ripple);
                assert_eq!(frame.pixels.len(), (frame.width * frame.height * 4) as usize);
                for (i, px) in frame.pixels.chunks_exact(4).enumerate() {
                    assert!(px[0] <= px[3], "scale {scale} t {ripple:?} pixel {i}: r={} > a={}", px[0], px[3]);
                    assert!(px[1] <= px[3], "scale {scale} t {ripple:?} pixel {i}: g={} > a={}", px[1], px[3]);
                    assert!(px[2] <= px[3], "scale {scale} t {ripple:?} pixel {i}: b={} > a={}", px[2], px[3]);
                }
                // The transparent corners stay fully transparent and the arrow is fully opaque.
                assert_eq!(frame.pixel(0, 0), [0, 0, 0, 0]);
                assert_eq!(max_alpha(&frame), 255, "scale {scale} t {ripple:?} must contain opaque pixels");
            }
        }
    }

    #[test]
    fn shadow_is_soft_and_offset_down_right() {
        let rast = CursorRasterizer::new(1.0);
        let (hx, hy) = rast.hotspot();
        let w = rast.width();
        let h = rast.height();

        // Arrow centroid (fully opaque silhouette pixels) vs. shadow centroid (blurred opacity):
        // the shadow must sit down-right of the arrow by ~SHADOW_OFFSET (1.6, 2.4 logical px).
        let mut arrow = (0.0f64, 0.0f64, 0.0f64);
        for py in 0..h {
            for px in 0..w {
                if rast.base_frame().pixel(px, py)[3] >= 150 {
                    arrow.0 += px as f64;
                    arrow.1 += py as f64;
                    arrow.2 += 1.0;
                }
            }
        }
        let mut shadow = (0.0f64, 0.0f64, 0.0f64);
        let mut shadow_peak = 0.0f32;
        for py in 0..h {
            for px in 0..w {
                let v = rast.shadow_alpha_at(px, py) as f64;
                shadow_peak = shadow_peak.max(v as f32);
                shadow.0 += v * px as f64;
                shadow.1 += v * py as f64;
                shadow.2 += v;
            }
        }
        let arrow_c = (arrow.0 / arrow.2, arrow.1 / arrow.2);
        let shadow_c = (shadow.0 / shadow.2, shadow.1 / shadow.2);
        let dx = shadow_c.0 - arrow_c.0;
        let dy = shadow_c.1 - arrow_c.1;
        assert!((dx - 1.6).abs() < 0.45, "shadow x offset {dx} should be ~1.6 px down-right");
        assert!((dy - 2.4).abs() < 0.5, "shadow y offset {dy} should be ~2.4 px down-right");
        assert!(shadow_peak > 0.15 && shadow_peak <= SHADOW_ALPHA + 0.001, "shadow peak {shadow_peak}");

        // Translucent soft shadow: no hard steps anywhere (largest neighbouring difference tiny).
        let mut max_step = 0.0f32;
        for py in 0..h {
            for px in 0..w {
                let v = rast.shadow_alpha_at(px, py);
                if px + 1 < w {
                    max_step = max_step.max((v - rast.shadow_alpha_at(px + 1, py)).abs());
                }
                if py + 1 < h {
                    max_step = max_step.max((v - rast.shadow_alpha_at(px, py + 1)).abs());
                }
            }
        }
        assert!(max_step < 0.09, "shadow edge is not soft (max adjacent delta {max_step})");

        // The shadow reads clearly just outside the lower-right edge, and vanishes up-left.
        let beyond_edge = rast.shadow_alpha_at((hx + 14) as u32, (hy + 10) as u32);
        assert!(beyond_edge > 0.02, "soft shadow beyond the right edge too faint: {beyond_edge}");
        assert!(rast.shadow_alpha_at(0, 0) < 0.005, "top-left corner must not be shadowed");
        let far_right = rast.shadow_alpha_at((hx + 30) as u32, (hy + 10) as u32);
        assert!(far_right < 0.002, "shadow must fade to zero far right: {far_right}");
    }

    #[test]
    fn hotspot_alignment_puts_white_tip_on_hotspot() {
        for scale in [1.0f32, 1.25, 1.5, 2.0] {
            let rast = CursorRasterizer::new(scale);
            // The rounded outer tip apex sits exactly on the hotspot (0, 0).
            let apex = rast.outer_signed_distance(0.0, 0.0);
            assert!(apex.abs() < 0.08, "scale {scale}: outer apex sd at hotspot = {apex}");
            assert!(rast.outer_signed_distance(0.6, 0.6) < 0.0, "inside just down-right of hotspot");
            assert!(rast.outer_signed_distance(-1.2, -1.2) > 0.0, "outside just up-left of hotspot");
            // The teal fill starts behind the white border.
            assert!(rast.inner_signed_distance(0.0, 0.0) > BORDER_WIDTH * 0.5);
            // The pixel at the hotspot is the white tip (neutral, opaque-ish).
            let frame = rast.base_frame();
            let tip = frame.pixel(frame.hotspot.0 as u32, frame.hotspot.1 as u32);
            assert!(tip[3] >= 180, "scale {scale}: tip alpha {} too low", tip[3]);
            let max_c = tip[0].max(tip[1]).max(tip[2]);
            let min_c = tip[0].min(tip[1]).min(tip[2]);
            assert!(min_c >= 170 && max_c - min_c <= 12, "scale {scale}: hotspot pixel must be white border, got {tip:?}");
        }
    }

    #[test]
    fn click_ripple_eases_out_and_fades() {
        assert_eq!(ease_out_cubic(0.0), 0.0);
        assert_eq!(ease_out_cubic(1.0), 1.0);
        assert_eq!(ease_out_cubic(-1.0), 0.0);
        assert_eq!(ease_out_cubic(2.0), 1.0);
        assert!((ease_out_cubic(0.5) - 0.875).abs() < 1e-6);
        let mut prev = 0.0;
        for step in 1..=20 {
            let v = ease_out_cubic(step as f32 / 20.0);
            assert!(v >= prev, "ease-out must be monotonic");
            prev = v;
        }

        assert!((ripple_radius(0.0) - RIPPLE_START_RADIUS).abs() < 1e-6);
        assert!((ripple_radius(1.0) - RIPPLE_END_RADIUS).abs() < 1e-6);
        assert!((ripple_alpha(0.0) - RIPPLE_ALPHA).abs() < 1e-6);
        assert!(ripple_alpha(1.0).abs() < 1e-6);
        let mut last_radius = 0.0;
        let mut last_alpha = 1.0;
        for step in 1..=20 {
            let t = step as f32 / 20.0;
            let radius = ripple_radius(t);
            let alpha = ripple_alpha(t);
            assert!(radius > last_radius, "ripple must expand monotonically");
            assert!(alpha < last_alpha, "ripple must fade monotonically");
            last_radius = radius;
            last_alpha = alpha;
        }
        // Cubic ease-out: most of the expansion happens in the first half.
        assert!(ripple_radius(0.5) > RIPPLE_START_RADIUS + 0.85 * (RIPPLE_END_RADIUS - RIPPLE_START_RADIUS));
        // Ring profile is soft-edged and reaches zero outside the stroke.
        assert_eq!(ripple_coverage(RIPPLE_START_RADIUS, RIPPLE_START_RADIUS), 1.0);
        assert_eq!(ripple_coverage(RIPPLE_START_RADIUS + RIPPLE_THICKNESS, RIPPLE_START_RADIUS), 0.0);

        // Rasterized ripple: the ring adds alpha at the eased radius and is gone at t >= 1.
        let rast = CursorRasterizer::new(1.0);
        let idle = rast.frame(None);
        let t = 0.25f32;
        let ring = rast.frame(Some(t));
        let r = ripple_radius(t).round() as i32;
        let (hx, hy) = rast.hotspot();
        let idle_a = idle.pixel((hx + r) as u32, hy as u32)[3];
        let ring_a = ring.pixel((hx + r) as u32, hy as u32)[3];
        assert!(ring_a > idle_a + 20, "ripple ring must be visible at radius {r}: {idle_a} -> {ring_a}");
        assert_eq!(rast.frame(Some(1.0)), idle, "finished ripple returns to the idle frame");
        assert_eq!(rast.frame(Some(0.0)), idle, "t=0 never shows a finished ripple");
    }

    #[test]
    fn dpi_scaling_sizes_canvas_and_hotspot() {
        let mut prev_bbox_w = 0i32;
        for scale in [1.0f32, 1.25, 1.5, 2.0] {
            let (w, h, hx, hy) = cursor_metrics(scale);
            assert_eq!(w, (CANVAS_LOGICAL * scale).round() as u32);
            assert_eq!(h, w);
            assert_eq!(hx, (HOTSPOT_LOGICAL.0 * scale).round() as i32);
            assert_eq!(hy, (HOTSPOT_LOGICAL.1 * scale).round() as i32);
            let rast = CursorRasterizer::new(scale);
            assert_eq!((rast.width(), rast.height()), (w, h));
            assert_eq!(rast.hotspot(), (hx, hy));

            // A point inside the teal body is filled with the brand teal family at every scale.
            let body = pixel_at_logical(rast.base_frame(), scale, 3.5, 8.0);
            assert!(body[3] >= 230, "scale {scale}: body alpha {} too low", body[3]);
            assert!(body[1] > body[0] + 40 && body[1] > body[2], "scale {scale}: body must be teal, got {body:?}");

            // The arrow's extent scales with the DPI factor (bounding box of the >58% opaque
            // arrow pixels - halo peaks at ~28% and the shadow below 42%, so they stay out).
            let mut min_x = i32::MAX;
            let mut max_x = i32::MIN;
            let mut min_y = i32::MAX;
            let mut max_y = i32::MIN;
            for (i, px) in rast.base_frame().pixels.chunks_exact(4).enumerate() {
                if px[3] >= 150 {
                    let x = (i as u32 % w) as i32;
                    let y = (i as u32 / w) as i32;
                    min_x = min_x.min(x);
                    max_x = max_x.max(x);
                    min_y = min_y.min(y);
                    max_y = max_y.max(y);
                }
            }
            let bbox_w = max_x - min_x + 1;
            let bbox_h = max_y - min_y + 1;
            assert!(bbox_w > prev_bbox_w, "scale {scale}: arrow bbox must grow");
            // Geometry is ~12 x 19.5 logical px; the opaque bbox scales linearly with DPI.
            assert!((bbox_w as f32 - 12.0 * scale).abs() <= 1.5, "scale {scale}: bbox width {bbox_w}");
            assert!((bbox_h as f32 - 19.5 * scale).abs() <= 1.5, "scale {scale}: bbox height {bbox_h}");
            prev_bbox_w = bbox_w;
        }
        // 2.0 is ~2x the 1.0 geometry.
        let r1 = CursorRasterizer::new(1.0);
        let r2 = CursorRasterizer::new(2.0);
        let w1 = r1.base_frame().width;
        let w2 = r2.base_frame().width;
        assert_eq!(w2, w1 * 2);
    }

    #[test]
    fn arrow_has_vertical_teal_gradient_and_halo() {
        let rast = CursorRasterizer::new(1.5);
        let frame = rast.base_frame();
        let top = pixel_at_logical(frame, 1.5, 3.2, 5.0);
        let bottom = pixel_at_logical(frame, 1.5, 6.8, 14.5);
        assert!(top[3] >= 240 && bottom[3] >= 240, "gradient samples must be inside the teal fill");
        assert!(top[1] > bottom[1] + 15, "teal must get darker down the arrow: {top:?} vs {bottom:?}");
        assert!(top[1] > top[2], "teal channels");
        // Halo peak at r = 15 is a subtle glow, never a hard opaque ring.
        let peak = halo_alpha(HALO_RADIUS);
        assert!(peak > 0.15 && peak <= HALO_MAX);
        assert_eq!(halo_alpha(HALO_OUTER), 0.0);
        assert!(halo_alpha(HALO_RADIUS) > halo_alpha(HALO_RADIUS + 4.0));
        assert!(halo_alpha(HALO_RADIUS) > halo_alpha(HALO_RADIUS - 5.0));
        // On the dark background the halo is visible around the tip (semi-transparent pixels).
        let halo_px = pixel_at_logical(frame, 1.5, -15.0, 0.0);
        assert!(halo_px[3] > 20 && halo_px[3] < 180, "halo pixel should be translucent, got {halo_px:?}");
    }

    #[test]
    fn standalone_ripple_frame_is_a_smooth_ring() {
        let frame = render_ripple_frame(1.0, 0.25);
        let (hx, hy) = frame.hotspot;
        assert_eq!(frame.pixel(hx as u32, hy as u32)[3], 0, "ripple center stays transparent");
        let r = ripple_radius(0.25).round() as i32;
        let ring_px = frame.pixel((hx + r) as u32, hy as u32);
        assert!(ring_px[3] > 40, "ring pixel should be visible: {ring_px:?}");
        for px in frame.pixels.chunks_exact(4) {
            assert!(px[0] <= px[3] && px[1] <= px[3] && px[2] <= px[3]);
        }
        assert_eq!(render_ripple_frame(1.0, 1.0).pixels.iter().filter(|&&v| v != 0).count(), 0);
        // BGRA conversion swaps red and blue only.
        let f = Frame { width: 1, height: 1, hotspot: (0, 0), pixels: vec![10, 20, 30, 40] };
        assert_eq!(f.to_bgra(), vec![30, 20, 10, 40]);
        // Composite over white/black: premultiplied source + background behind.
        let c = Frame { width: 1, height: 1, hotspot: (0, 0), pixels: vec![128, 0, 0, 128] };
        let over_white = c.composite_over([255, 255, 255]);
        assert_eq!(over_white[0], 255);
        assert!(over_white[1] >= 126 && over_white[1] <= 128);
        let over_black = c.composite_over([0, 0, 0]);
        assert_eq!(over_black, vec![128, 0, 0]);
    }
}

