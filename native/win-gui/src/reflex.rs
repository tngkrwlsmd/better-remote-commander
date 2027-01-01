//! Local reflex primitives shared by `find_color` and `uia_find` (Phase 4).
//!
//! These are pure, platform-independent algorithms so the whole behaviour is unit-tested on any
//! host (Linux `cargo test` included). The Windows-only parts (DXGI frame pixels, UIA element
//! collection) live in `capture.rs` / `uia.rs` and only feed data in.
//!
//! ## `find_color`
//! Scans a top-down BGRA frame for pixels within a Euclidean RGB tolerance of the target colour,
//! buckets matching pixels into `clusterRadius`-sized grid cells, merges 8-connected cells with a
//! union-find so a blob larger than one cell stays one cluster while two separate blobs stay
//! separate, then filters by `minPixels` and orders the surviving clusters by `prefer`:
//!   - `largest`        most matching pixels first (tie: nearest to center)
//!   - `nearest_center` closest centroid to the ROI (or screen) center first (tie: largest)
//!   - `first`          first matching pixel in scan order (top-to-bottom, left-to-right)
//! The centroid is the rounded pixel average; `bbox` is the tight in-frame bounding box.
//!
//! ## `uia_find`
//! Matches collected UIA control nodes (visible, enabled, non-empty bounds) by name and UIA
//! control type; never reads or returns a control's value (password fields are flagged with
//! `is_password` only).
//!
//! With `exact: false` matches are strictly ranked so an exact control always beats a fuzzy
//! one: (1) exact name match (ordinal exact before case-insensitive exact), (2) prefix match,
//! (3) substring match. Ties break on interactive control type first, then shorter names, then
//! top-to-bottom / left-to-right position.
//!
//! ## `uia_list`
//! A bounded, secret-safe summary of the foreground window's visible, enabled interactive
//! controls (type + name only, password fields masked as `[password]`; a Value is never read).
//! Count and total serialized bytes are capped so the list can be fed to the planner on turn 1.

use crate::protocol::HelperError;
use serde_json::Value;

pub const DEFAULT_TOLERANCE: u8 = 24;
pub const DEFAULT_MIN_PIXELS: usize = 4;
pub const DEFAULT_CLUSTER_RADIUS: u32 = 8;
pub const DEFAULT_MAX_RESULTS: usize = 5;
pub const MAX_RESULTS_CAP: usize = 32;
pub const MIN_CLUSTER_RADIUS: u32 = 1;
pub const MAX_CLUSTER_RADIUS: u32 = 128;
pub const MAX_STRIDE: u32 = 2;
pub const DEFAULT_UIA_MAX_RESULTS: usize = 5;
pub const MAX_UIA_RESULTS_CAP: usize = 20;
pub const MAX_UIA_NAME_CHARS: usize = 256;
pub const DEFAULT_UIA_LIST_MAX_CONTROLS: usize = 40;
pub const MAX_UIA_LIST_CONTROLS_CAP: usize = 512;
pub const MAX_UIA_LIST_BYTES: usize = 131_072;
pub const MAX_UIA_SUMMARY_NAME_CHARS: usize = 80;
pub const MASKED_PASSWORD_NAME: &str = "[password]";

fn invalid(message: impl Into<String>) -> HelperError {
    HelperError::new("INVALID_ARGUMENT", message)
}

fn opt_i64(req: &Value, key: &str) -> Result<Option<i64>, HelperError> {
    match req.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or_else(|| invalid(format!("'{}' must be an integer", key))),
    }
}

// ---------------------------------------------------------------------------
// find_color
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prefer {
    Largest,
    NearestCenter,
    First,
}

impl Prefer {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "largest" => Some(Self::Largest),
            "nearest_center" | "nearest-center" => Some(Self::NearestCenter),
            "first" => Some(Self::First),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Roi {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Validated `find_color` request. All fields except `rgb` have safe defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColorQuery {
    pub rgb: [u8; 3],
    pub tolerance: u8,
    pub roi: Option<Roi>,
    pub min_pixels: usize,
    pub cluster_radius: u32,
    pub prefer: Prefer,
    pub max_results: usize,
    pub stride: u32,
}

impl ColorQuery {
    pub fn from_json(req: &Value) -> Result<Self, HelperError> {
        let arr = req
            .get("rgb")
            .and_then(|v| v.as_array())
            .filter(|a| a.len() == 3)
            .ok_or_else(|| invalid("'rgb' must be an array of 3 integers 0-255"))?;
        let mut rgb = [0u8; 3];
        for (index, item) in arr.iter().enumerate() {
            let channel = item
                .as_i64()
                .filter(|n| (0..=255).contains(n))
                .ok_or_else(|| invalid("'rgb' channels must be integers 0-255"))?;
            rgb[index] = channel as u8;
        }
        let tolerance = match opt_i64(req, "tolerance")? {
            None => DEFAULT_TOLERANCE,
            Some(n) if (0..=255).contains(&n) => n as u8,
            Some(_) => return Err(invalid("'tolerance' must be an integer 0-255")),
        };
        let min_pixels = match opt_i64(req, "minPixels")? {
            None => DEFAULT_MIN_PIXELS,
            Some(n) if (1..=4_000_000).contains(&n) => n as usize,
            Some(_) => return Err(invalid("'minPixels' must be an integer 1-4000000")),
        };
        let cluster_radius = match opt_i64(req, "clusterRadius")? {
            None => DEFAULT_CLUSTER_RADIUS,
            Some(n) if (MIN_CLUSTER_RADIUS as i64..=MAX_CLUSTER_RADIUS as i64).contains(&n) => n as u32,
            Some(_) => return Err(invalid("'clusterRadius' must be an integer 1-128")),
        };
        let max_results = match opt_i64(req, "maxResults")? {
            None => DEFAULT_MAX_RESULTS,
            Some(n) if (1..=MAX_RESULTS_CAP as i64).contains(&n) => n as usize,
            Some(_) => return Err(invalid("'maxResults' must be an integer 1-32")),
        };
        let stride = match opt_i64(req, "stride")? {
            None => 1,
            Some(n) if (1..=MAX_STRIDE as i64).contains(&n) => n as u32,
            Some(_) => return Err(invalid("'stride' must be 1 or 2")),
        };
        let prefer = match req.get("prefer") {
            None | Some(Value::Null) => Prefer::Largest,
            Some(value) => {
                let text = value
                    .as_str()
                    .ok_or_else(|| invalid("'prefer' must be a string"))?;
                Prefer::parse(text)
                    .ok_or_else(|| invalid("'prefer' must be largest, nearest_center or first"))?
            }
        };
        let roi = match req.get("roi") {
            None | Some(Value::Null) => None,
            Some(value) => Some(parse_roi(value)?),
        };
        Ok(Self { rgb, tolerance, roi, min_pixels, cluster_radius, prefer, max_results, stride })
    }
}

fn parse_roi(value: &Value) -> Result<Roi, HelperError> {
    let object = value.as_object().ok_or_else(|| invalid("'roi' must be an object {x,y,width,height}"))?;
    let field = |key: &str| -> Result<i64, HelperError> {
        object
            .get(key)
            .and_then(|v| v.as_i64())
            .ok_or_else(|| invalid(format!("'roi.{}' must be an integer", key)))
    };
    let x = field("x")?;
    let y = field("y")?;
    let width = field("width")?;
    let height = field("height")?;
    if !(0..=100_000).contains(&x) || !(0..=100_000).contains(&y) {
        return Err(invalid("'roi' x/y must be 0-100000"));
    }
    if !(1..=100_000).contains(&width) || !(1..=100_000).contains(&height) {
        return Err(invalid("'roi' width/height must be 1-100000"));
    }
    Ok(Roi { x: x as u32, y: y as u32, width: width as u32, height: height as u32 })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColorMatch {
    pub x: i32,
    pub y: i32,
    pub pixels: usize,
    pub bbox: Roi,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColorScanResult {
    pub matches: Vec<ColorMatch>,
    /// Pixels sampled (after ROI clipping and stride).
    pub sampled: usize,
    /// Matching pixels among the sampled ones.
    pub matched_pixels: usize,
}

impl ColorScanResult {
    fn empty() -> Self {
        Self { matches: Vec::new(), sampled: 0, matched_pixels: 0 }
    }
}

#[derive(Debug, Clone, Copy)]
struct Cell {
    count: u32,
    sum_x: u64,
    sum_y: u64,
    min_x: u32,
    max_x: u32,
    min_y: u32,
    max_y: u32,
    first_x: u32,
    first_y: u32,
}

impl Cell {
    fn new(x: u32, y: u32) -> Self {
        Self {
            count: 0,
            sum_x: 0,
            sum_y: 0,
            min_x: x,
            max_x: x,
            min_y: y,
            max_y: y,
            first_x: x,
            first_y: y,
        }
    }

    fn add(&mut self, x: u32, y: u32) {
        if self.count == 0 {
            self.min_x = x;
            self.max_x = x;
            self.min_y = y;
            self.max_y = y;
            self.first_x = x;
            self.first_y = y;
        } else {
            self.min_x = self.min_x.min(x);
            self.max_x = self.max_x.max(x);
            self.min_y = self.min_y.min(y);
            self.max_y = self.max_y.max(y);
            if (y, x) < (self.first_y, self.first_x) {
                self.first_x = x;
                self.first_y = y;
            }
        }
        self.count += 1;
        self.sum_x += x as u64;
        self.sum_y += y as u64;
    }

    fn merge(&mut self, other: &Cell) {
        if self.count == 0 {
            *self = *other;
            return;
        }
        if other.count == 0 {
            return;
        }
        self.count += other.count;
        self.sum_x += other.sum_x;
        self.sum_y += other.sum_y;
        self.min_x = self.min_x.min(other.min_x);
        self.max_x = self.max_x.max(other.max_x);
        self.min_y = self.min_y.min(other.min_y);
        self.max_y = self.max_y.max(other.max_y);
        if (other.first_y, other.first_x) < (self.first_y, self.first_x) {
            self.first_x = other.first_x;
            self.first_y = other.first_y;
        }
    }
}

struct Candidate {
    x: i32,
    y: i32,
    pixels: usize,
    bbox: Roi,
    first_x: u32,
    first_y: u32,
    dist_sq: i128,
}

fn div_round(sum: u64, count: u64) -> u32 {
    if count == 0 {
        return 0;
    }
    ((sum + count / 2) / count) as u32
}

fn clip_roi(roi: Option<Roi>, width: u32, height: u32) -> (u32, u32, u32, u32) {
    match roi {
        None => (0, 0, width, height),
        Some(r) => {
            let x0 = r.x.min(width);
            let y0 = r.y.min(height);
            let x1 = r.x.saturating_add(r.width).min(width);
            let y1 = r.y.saturating_add(r.height).min(height);
            (x0, y0, x1.saturating_sub(x0), y1.saturating_sub(y0))
        }
    }
}

/// Scan a top-down BGRA frame (`pixels.len() >= width*height*4`) for the target colour.
pub fn find_color_in_bgra(
    pixels: &[u8],
    width: u32,
    height: u32,
    query: &ColorQuery,
) -> Result<ColorScanResult, HelperError> {
    if width == 0 || height == 0 {
        return Ok(ColorScanResult::empty());
    }
    let needed = (width as usize)
        .saturating_mul(height as usize)
        .saturating_mul(4);
    if pixels.len() < needed {
        return Err(HelperError::new(
            "GUI_CAPTURE_FAILED",
            "the frame buffer is smaller than width*height*4",
        ));
    }
    let (rx, ry, rw, rh) = clip_roi(query.roi, width, height);
    if rw == 0 || rh == 0 {
        return Ok(ColorScanResult::empty());
    }
    let cell_size = query.cluster_radius.max(1) as i64;
    let [target_r, target_g, target_b] = query.rgb;
    let (tr, tg, tb) = (target_r as i32, target_g as i32, target_b as i32);
    let tolerance = query.tolerance as i32;
    let tolerance_sq = tolerance * tolerance;
    let stride = query.stride.max(1);

    let mut cells: std::collections::HashMap<(i64, i64), Cell> = std::collections::HashMap::new();
    let mut sampled: usize = 0;
    let mut matched_pixels: usize = 0;

    let mut y = ry;
    while y < ry.saturating_add(rh) {
        let row = (y as usize) * (width as usize);
        let mut x = rx;
        while x < rx.saturating_add(rw) {
            sampled += 1;
            let offset = (row + x as usize) * 4;
            let b = pixels[offset] as i32;
            let g = pixels[offset + 1] as i32;
            let r = pixels[offset + 2] as i32;
            let dr = r - tr;
            let dg = g - tg;
            let db = b - tb;
            if dr * dr + dg * dg + db * db <= tolerance_sq {
                matched_pixels += 1;
                let key = (((y - ry) as i64) / cell_size, ((x - rx) as i64) / cell_size);
                cells
                    .entry(key)
                    .or_insert_with(|| Cell::new(x, y))
                    .add(x, y);
            }
            x += stride;
        }
        y += stride;
    }

    if matched_pixels == 0 {
        return Ok(ColorScanResult { matches: Vec::new(), sampled, matched_pixels });
    }

    // Deterministic cell order (top-to-bottom, left-to-right).
    let mut keys: Vec<(i64, i64)> = cells.keys().copied().collect();
    keys.sort_unstable();
    let index: std::collections::HashMap<(i64, i64), usize> =
        keys.iter().enumerate().map(|(i, key)| (*key, i)).collect();
    let count = keys.len();
    let mut parent: Vec<usize> = (0..count).collect();
    fn find_root(parent: &mut [usize], mut node: usize) -> usize {
        while parent[node] != node {
            parent[node] = parent[parent[node]];
            node = parent[node];
        }
        node
    }
    for (i, &(cy, cx)) in keys.iter().enumerate() {
        for dy in -1..=1i64 {
            for dx in -1..=1i64 {
                if dx == 0 && dy == 0 {
                    continue;
                }
                if let Some(&j) = index.get(&(cy + dy, cx + dx)) {
                    let a = find_root(&mut parent, i);
                    let b = find_root(&mut parent, j);
                    if a != b {
                        if a < b {
                            parent[b] = a;
                        } else {
                            parent[a] = b;
                        }
                    }
                }
            }
        }
    }
    let mut clusters: std::collections::HashMap<usize, Cell> = std::collections::HashMap::new();
    for (i, key) in keys.iter().enumerate() {
        let root = find_root(&mut parent, i);
        let cell = &cells[key];
        match clusters.get_mut(&root) {
            Some(cluster) => cluster.merge(cell),
            None => {
                clusters.insert(root, *cell);
            }
        }
    }

    // Center used by `nearest_center`: the ROI center, or the frame center without an ROI.
    let center_x2: i128 = (rx as i128) * 2 + rw as i128;
    let center_y2: i128 = (ry as i128) * 2 + rh as i128;

    let mut candidates: Vec<Candidate> = clusters
        .into_values()
        .filter(|cluster| cluster.count as usize >= query.min_pixels)
        .map(|cluster| {
            let x = div_round(cluster.sum_x, cluster.count as u64);
            let y = div_round(cluster.sum_y, cluster.count as u64);
            let dx = x as i128 * 2 - center_x2;
            let dy = y as i128 * 2 - center_y2;
            Candidate {
                x: x as i32,
                y: y as i32,
                pixels: cluster.count as usize,
                bbox: Roi {
                    x: cluster.min_x,
                    y: cluster.min_y,
                    width: cluster.max_x - cluster.min_x + 1,
                    height: cluster.max_y - cluster.min_y + 1,
                },
                first_x: cluster.first_x,
                first_y: cluster.first_y,
                dist_sq: dx * dx + dy * dy,
            }
        })
        .collect();

    match query.prefer {
        Prefer::Largest => candidates.sort_by(|a, b| {
            b.pixels
                .cmp(&a.pixels)
                .then(a.dist_sq.cmp(&b.dist_sq))
                .then((a.y, a.x).cmp(&(b.y, b.x)))
        }),
        Prefer::NearestCenter => candidates.sort_by(|a, b| {
            a.dist_sq
                .cmp(&b.dist_sq)
                .then(b.pixels.cmp(&a.pixels))
                .then((a.y, a.x).cmp(&(b.y, b.x)))
        }),
        Prefer::First => candidates.sort_by(|a, b| {
            (a.first_y, a.first_x)
                .cmp(&(b.first_y, b.first_x))
                .then((a.y, a.x).cmp(&(b.y, b.x)))
        }),
    }
    candidates.truncate(query.max_results);
    let matches = candidates
        .into_iter()
        .map(|c| ColorMatch { x: c.x, y: c.y, pixels: c.pixels, bbox: c.bbox })
        .collect();
    Ok(ColorScanResult { matches, sampled, matched_pixels })
}

// ---------------------------------------------------------------------------
// uia_find (pure matcher)
// ---------------------------------------------------------------------------

const CONTROL_TYPES: &[(&str, i32)] = &[
    ("button", 50000),
    ("calendar", 50001),
    ("checkbox", 50002),
    ("combobox", 50003),
    ("edit", 50004),
    ("hyperlink", 50005),
    ("image", 50006),
    ("listitem", 50007),
    ("list", 50008),
    ("menu", 50009),
    ("menubar", 50010),
    ("menuitem", 50011),
    ("progressbar", 50012),
    ("radiobutton", 50013),
    ("scrollbar", 50014),
    ("slider", 50015),
    ("spinner", 50016),
    ("statusbar", 50017),
    ("tab", 50018),
    ("tabitem", 50019),
    ("text", 50020),
    ("toolbar", 50021),
    ("tooltip", 50022),
    ("tree", 50023),
    ("treeitem", 50024),
    ("custom", 50025),
    ("group", 50026),
    ("thumb", 50027),
    ("datagrid", 50028),
    ("dataitem", 50029),
    ("document", 50030),
    ("splitbutton", 50031),
    ("window", 50032),
    ("pane", 50033),
    ("header", 50034),
    ("headeritem", 50035),
    ("table", 50036),
    ("titlebar", 50037),
    ("separator", 50038),
    ("semanticzoom", 50039),
    ("appbar", 50040),
];

/// Resolve a UIA control type by canonical name ("Button", "edit", ...) or numeric id.
pub fn control_type_id(value: &str) -> Option<i32> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        let id: i32 = trimmed.parse().ok()?;
        return CONTROL_TYPES.iter().find(|(_, v)| *v == id).map(|(_, v)| *v);
    }
    let normalized = trimmed.to_ascii_lowercase().replace(['_', '-', ' '], "");
    CONTROL_TYPES
        .iter()
        .find(|(name, _)| *name == normalized)
        .map(|(_, id)| *id)
}

/// Canonical lowercase control type name for a numeric UIA control type id.
pub fn control_type_name(id: i32) -> &'static str {
    CONTROL_TYPES
        .iter()
        .find(|(_, value)| *value == id)
        .map(|(name, _)| *name)
        .unwrap_or("unknown")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiaQuery {
    pub name: Option<String>,
    pub exact: bool,
    pub control_type: Option<i32>,
    pub window_id: Option<String>,
    pub max_results: usize,
}

impl UiaQuery {
    pub fn from_json(req: &Value) -> Result<Self, HelperError> {
        let name = match req.get("name") {
            None | Some(Value::Null) => None,
            Some(value) => {
                let text = value.as_str().ok_or_else(|| invalid("'name' must be a string"))?;
                let trimmed = text.trim();
                let chars = trimmed.chars().count();
                if chars == 0 || chars > MAX_UIA_NAME_CHARS {
                    return Err(invalid("'name' must be 1-256 characters"));
                }
                Some(trimmed.to_string())
            }
        };
        let exact = match req.get("exact") {
            None | Some(Value::Null) => false,
            Some(value) => value.as_bool().ok_or_else(|| invalid("'exact' must be a boolean"))?,
        };
        let control_type = match req.get("controlType") {
            None | Some(Value::Null) => None,
            Some(value) => {
                let text = value.as_str().ok_or_else(|| invalid("'controlType' must be a string"))?;
                Some(control_type_id(text).ok_or_else(|| invalid(format!("unknown controlType '{}'", text.chars().take(40).collect::<String>())))?)
            }
        };
        let window_id = match req.get("windowId") {
            None | Some(Value::Null) => None,
            Some(value) => {
                let text = value.as_str().ok_or_else(|| invalid("'windowId' must be a string"))?;
                if text.is_empty() || text.len() > 24 || !text.chars().all(|c| c.is_ascii_digit()) {
                    return Err(invalid("'windowId' must be a decimal window handle"));
                }
                Some(text.to_string())
            }
        };
        let max_results = match opt_i64(req, "maxResults")? {
            None => DEFAULT_UIA_MAX_RESULTS,
            Some(n) if (1..=MAX_UIA_RESULTS_CAP as i64).contains(&n) => n as usize,
            Some(_) => return Err(invalid("'maxResults' must be an integer 1-20")),
        };
        if name.is_none() && control_type.is_none() {
            return Err(invalid("uia_find needs 'name' and/or 'controlType'"));
        }
        Ok(Self { name, exact, control_type, window_id, max_results })
    }
}

/// One UIA control collected from a window. Never carries a control value (password safety).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiaNode {
    pub name: String,
    /// Canonical lowercase control type name (`control_type_name`).
    pub control_type: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub enabled: bool,
    pub offscreen: bool,
    pub is_password: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiaMatch {
    pub name: String,
    pub control_type: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub center_x: i32,
    pub center_y: i32,
    pub enabled: bool,
    pub is_password: bool,
}

/// UIA control types a person can act on (used to keep the `uia_list` summary compact).
pub fn is_interactive_control_type(name: &str) -> bool {
    matches!(
        name,
        "button"
            | "checkbox"
            | "combobox"
            | "edit"
            | "hyperlink"
            | "listitem"
            | "menuitem"
            | "radiobutton"
            | "splitbutton"
            | "slider"
            | "spinner"
            | "tabitem"
            | "treeitem"
            | "dataitem"
            | "thumb"
    )
}

/// 0 = exact name, 1 = prefix, 2 = substring; None when the name does not match at all.
/// `needle_lower` is the trimmed, lowercased query name. With `exact: true` only an exact
/// (case-insensitive) name matches.
fn uia_name_tier(name: &str, needle_lower: &str, exact: bool) -> Option<u8> {
    let haystack = name.trim().to_lowercase();
    if haystack.is_empty() {
        return None;
    }
    if haystack == needle_lower {
        return Some(0);
    }
    if exact {
        return None;
    }
    if haystack.starts_with(needle_lower) {
        return Some(1);
    }
    if haystack.contains(needle_lower) {
        return Some(2);
    }
    None
}

/// Match tier of `node` against `query`: None when filtered out (hidden, disabled, empty bounds,
/// wrong control type, or name does not match).
fn uia_node_rank(node: &UiaNode, query: &UiaQuery) -> Option<(u8, bool)> {
    if !node.enabled || node.offscreen || node.width <= 0 || node.height <= 0 {
        return None;
    }
    if let Some(want_id) = query.control_type {
        if node.control_type != control_type_name(want_id) {
            return None;
        }
    }
    if let Some(needle) = query.name.as_ref() {
        let needle_trimmed = needle.trim();
        let needle_lower = needle_trimmed.to_lowercase();
        let tier = uia_name_tier(&node.name, &needle_lower, query.exact)?;
        // Ordinal (case-sensitive) exact match is the strongest signal inside tier 0.
        let ordinal_exact = node.name.trim() == needle_trimmed;
        return Some((tier, ordinal_exact));
    }
    Some((0, false))
}

/// Filter collected nodes and rank matching controls: exact name first, then prefix, then
/// substring; ties break on interactive control type, shorter name, then top-to-bottom /
/// left-to-right position.
#[cfg_attr(all(not(windows), not(test)), allow(dead_code))]
pub fn match_uia_nodes(nodes: &[UiaNode], query: &UiaQuery) -> Vec<UiaMatch> {
    struct Ranked {
        tier: u8,
        ordinal_bad: u8,
        interactive_bad: u8,
        name_chars: usize,
        matched: UiaMatch,
    }
    let mut ranked: Vec<Ranked> = nodes
        .iter()
        .filter_map(|node| {
            let (tier, ordinal_exact) = uia_node_rank(node, query)?;
            Some(Ranked {
                tier,
                ordinal_bad: if ordinal_exact { 0 } else { 1 },
                interactive_bad: if is_interactive_control_type(&node.control_type) { 0 } else { 1 },
                name_chars: node.name.trim().chars().count(),
                matched: UiaMatch {
                    name: node.name.trim().chars().take(120).collect(),
                    control_type: node.control_type.clone(),
                    x: node.x,
                    y: node.y,
                    width: node.width,
                    height: node.height,
                    center_x: node.x + node.width / 2,
                    center_y: node.y + node.height / 2,
                    enabled: node.enabled,
                    is_password: node.is_password,
                },
            })
        })
        .collect();
    ranked.sort_by(|a, b| {
        (
            a.tier,
            a.ordinal_bad,
            a.name_chars,
            a.interactive_bad,
            a.matched.y,
            a.matched.x,
            a.matched.name.as_str(),
        )
            .cmp(&(
                b.tier,
                b.ordinal_bad,
                b.name_chars,
                b.interactive_bad,
                b.matched.y,
                b.matched.x,
                b.matched.name.as_str(),
            ))
    });
    let mut found: Vec<UiaMatch> = ranked.into_iter().map(|entry| entry.matched).collect();
    found.truncate(query.max_results);
    found
}

// ---------------------------------------------------------------------------
// uia_list (pure bounded, secret-safe foreground control summary)
// ---------------------------------------------------------------------------

/// Validated `uia_list` request. All fields are optional.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiaListQuery {
    pub window_id: Option<String>,
    pub max_controls: usize,
    /// Include screen-pixel bounds (`x`,`y`,`width`,`height`) per control and keep same-named
    /// controls distinct. Used by the agent's privacy redaction pass to know which regions to box.
    pub include_bounds: bool,
}

impl UiaListQuery {
    pub fn from_json(req: &Value) -> Result<Self, HelperError> {
        let window_id = match req.get("windowId") {
            None | Some(Value::Null) => None,
            Some(value) => {
                let text = value.as_str().ok_or_else(|| invalid("'windowId' must be a string"))?;
                if text.is_empty() || text.len() > 24 || !text.chars().all(|c| c.is_ascii_digit()) {
                    return Err(invalid("'windowId' must be a decimal window handle"));
                }
                Some(text.to_string())
            }
        };
        let max_controls = match opt_i64(req, "maxControls")? {
            None => DEFAULT_UIA_LIST_MAX_CONTROLS,
            Some(n) if (1..=MAX_UIA_LIST_CONTROLS_CAP as i64).contains(&n) => n as usize,
            Some(_) => return Err(invalid(format!("'maxControls' must be an integer 1-{}", MAX_UIA_LIST_CONTROLS_CAP))),
        };
        let include_bounds = match req.get("includeBounds") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(flag)) => *flag,
            Some(_) => return Err(invalid("'includeBounds' must be a boolean")),
        };
        Ok(Self { window_id, max_controls, include_bounds })
    }
}

/// One control in the compact foreground summary: never carries a control value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiaSummaryItem {
    pub name: String,
    pub control_type: String,
    pub is_password: bool,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiaSummary {
    pub controls: Vec<UiaSummaryItem>,
    /// Distinct interactive controls seen before the count/byte caps were applied.
    pub total: usize,
    pub truncated: bool,
}

/// Build a bounded, secret-safe control summary from collected UIA nodes: only visible, enabled
/// interactive controls with a name (or password flag), deduplicated, sorted top-to-bottom /
/// left-to-right, password fields masked as `[password]`, count and bytes capped. No control
/// value is ever present on `UiaNode`.
#[cfg_attr(all(not(windows), not(test)), allow(dead_code))]
pub fn summarize_uia_nodes(nodes: &[UiaNode], query: &UiaListQuery) -> UiaSummary {
    let mut candidates: Vec<(i32, i32, UiaSummaryItem)> = Vec::new();
    let mut seen: std::collections::HashSet<(String, String, bool, i32, i32, i32, i32)> = std::collections::HashSet::new();
    for node in nodes {
        if !node.enabled || node.offscreen || node.width <= 0 || node.height <= 0 {
            continue;
        }
        if !is_interactive_control_type(&node.control_type) {
            continue;
        }
        let trimmed = node.name.trim();
        if trimmed.is_empty() && !node.is_password {
            continue;
        }
        let name = if node.is_password {
            MASKED_PASSWORD_NAME.to_string()
        } else {
            // Collapse whitespace runs and clip long labels so one control cannot blow the budget.
            let collapsed = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
            collapsed.chars().take(MAX_UIA_SUMMARY_NAME_CHARS).collect::<String>()
        };
        let item = UiaSummaryItem {
            name: name.clone(),
            control_type: node.control_type.clone(),
            is_password: node.is_password,
            x: node.x,
            y: node.y,
            width: node.width,
            height: node.height,
        };
        // With bounds requested, same-named controls at different places stay distinct so every
        // PII-labelled region gets its own redaction rectangle (the plain summary dedupes by name).
        let key = if query.include_bounds {
            (name, node.control_type.clone(), node.is_password, node.x, node.y, node.width, node.height)
        } else {
            (name, node.control_type.clone(), node.is_password, 0, 0, 0, 0)
        };
        if !seen.insert(key) {
            continue;
        }
        candidates.push((node.y, node.x, item));
    }
    candidates.sort_by(|a, b| (a.0, a.1, &a.2.name, &a.2.control_type).cmp(&(b.0, b.1, &b.2.name, &b.2.control_type)));
    let total = candidates.len();
    let mut controls: Vec<UiaSummaryItem> = Vec::new();
    let mut bytes = 0usize;
    let mut truncated = false;
    for (_, _, item) in candidates {
        if controls.len() >= query.max_controls {
            truncated = true;
            continue;
        }
        // JSON-ish estimate: name + control type + fixed overhead per entry.
        let cost = item.name.len() + item.control_type.len() + 32;
        if bytes + cost > MAX_UIA_LIST_BYTES {
            truncated = true;
            continue;
        }
        bytes += cost;
        controls.push(item);
    }
    UiaSummary { controls, total, truncated }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RED: [u8; 3] = [255, 0, 0];

    fn blank(width: u32, height: u32) -> Vec<u8> {
        // Dark blue-ish background, BGRA order (B, G, R, A).
        vec![40, 20, 10, 255].repeat((width * height) as usize)
    }

    fn paint_rect(pixels: &mut [u8], width: u32, x0: u32, y0: u32, w: u32, h: u32, rgb: [u8; 3]) {
        for y in y0..y0 + h {
            for x in x0..x0 + w {
                let o = ((y * width + x) * 4) as usize;
                pixels[o] = rgb[2];
                pixels[o + 1] = rgb[1];
                pixels[o + 2] = rgb[0];
                pixels[o + 3] = 255;
            }
        }
    }

    fn query() -> ColorQuery {
        ColorQuery {
            rgb: RED,
            tolerance: 24,
            roi: None,
            min_pixels: 4,
            cluster_radius: 8,
            prefer: Prefer::Largest,
            max_results: 5,
            stride: 1,
        }
    }

    fn scan_and_first(pixels: &[u8], w: u32, h: u32, q: ColorQuery) -> Option<ColorMatch> {
        let result = find_color_in_bgra(pixels, w, h, &q).unwrap();
        result.matches.into_iter().next()
    }

    #[test]
    fn exact_cluster_centroid_bbox_and_pixel_count() {
        let (w, h) = (40u32, 30u32);
        let mut pixels = blank(w, h);
        paint_rect(&mut pixels, w, 5, 7, 4, 4, RED);
        let result = find_color_in_bgra(&pixels, w, h, &query()).unwrap();
        assert_eq!(result.matches.len(), 1);
        let m = &result.matches[0];
        // 4x4 block x 5..=8, y 7..=10 -> centroid (6.5, 8.5) rounds to (7, 9).
        assert_eq!((m.x, m.y), (7, 9));
        assert_eq!(m.pixels, 16);
        assert_eq!(m.bbox, Roi { x: 5, y: 7, width: 4, height: 4 });
        assert_eq!(result.matched_pixels, 16);
        assert_eq!(result.sampled, 40 * 30);
    }

    #[test]
    fn blob_spanning_multiple_grid_cells_stays_one_cluster() {
        let (w, h) = (64u32, 64u32);
        let mut pixels = blank(w, h);
        let mut q = query();
        q.cluster_radius = 4;
        paint_rect(&mut pixels, w, 10, 10, 11, 9, RED); // 99 px spanning several 4px cells
        let result = find_color_in_bgra(&pixels, w, h, &q).unwrap();
        assert_eq!(result.matches.len(), 1);
        let m = &result.matches[0];
        assert_eq!(m.pixels, 99);
        // x 10..=20 average 15, y 10..=18 average 14.
        assert_eq!((m.x, m.y), (15, 14));
        assert_eq!(m.bbox, Roi { x: 10, y: 10, width: 11, height: 9 });
    }

    #[test]
    fn two_separate_blobs_pick_largest_then_nearest_center_then_first() {
        let (w, h) = (100u32, 100u32);
        let mut pixels = blank(w, h);
        paint_rect(&mut pixels, w, 70, 70, 6, 6, RED); // far right/bottom, 36 px (largest)
        paint_rect(&mut pixels, w, 46, 46, 4, 4, RED); // near center (50,50), 16 px
        paint_rect(&mut pixels, w, 2, 2, 3, 3, RED); // top-left, first in scan order, 9 px

        let mut q = query();
        q.prefer = Prefer::Largest;
        let largest = find_color_in_bgra(&pixels, w, h, &q).unwrap();
        assert_eq!(largest.matches.len(), 3);
        assert_eq!(largest.matches[0].pixels, 36);
        assert_eq!(largest.matches[1].pixels, 16);
        assert_eq!(largest.matches[2].pixels, 9);

        q.prefer = Prefer::NearestCenter;
        let nearest = find_color_in_bgra(&pixels, w, h, &q).unwrap();
        assert_eq!(nearest.matches[0].pixels, 16);
        assert_eq!((nearest.matches[0].x, nearest.matches[0].y), (48, 48));

        q.prefer = Prefer::First;
        let first = find_color_in_bgra(&pixels, w, h, &q).unwrap();
        assert_eq!((first.matches[0].x, first.matches[0].y), (3, 3));

        q.max_results = 1;
        let capped = find_color_in_bgra(&pixels, w, h, &q).unwrap();
        assert_eq!(capped.matches.len(), 1);
    }

    #[test]
    fn roi_is_clipped_to_the_frame_and_limits_the_scan() {
        let (w, h) = (50u32, 40u32);
        let mut pixels = blank(w, h);
        paint_rect(&mut pixels, w, 5, 5, 4, 4, RED); // inside ROI
        paint_rect(&mut pixels, w, 35, 30, 4, 4, RED); // outside ROI
        let mut q = query();
        q.roi = Some(Roi { x: 0, y: 0, width: 20, height: 20 });
        let result = find_color_in_bgra(&pixels, w, h, &q).unwrap();
        assert_eq!(result.matches.len(), 1);
        assert_eq!((result.matches[0].x, result.matches[0].y), (7, 7));
        assert_eq!(result.sampled, 20 * 20);

        // ROI extending past the frame clips to the frame; a ROI starting outside is empty.
        q.roi = Some(Roi { x: 30, y: 25, width: 100, height: 100 });
        let clipped = find_color_in_bgra(&pixels, w, h, &q).unwrap();
        assert_eq!(clipped.matches.len(), 1);
        assert_eq!((clipped.matches[0].x, clipped.matches[0].y), (37, 32));
        assert_eq!(clipped.sampled, 20 * 15);

        q.roi = Some(Roi { x: 60, y: 50, width: 10, height: 10 });
        let outside = find_color_in_bgra(&pixels, w, h, &q).unwrap();
        assert!(outside.matches.is_empty());
        assert_eq!(outside.sampled, 0);
    }

    #[test]
    fn tolerance_and_min_pixels_filter_candidates() {
        let (w, h) = (30u32, 30u32);
        let mut pixels = blank(w, h);
        // rgb(240, 10, 10) is within Euclidean 24 of (255, 0, 0): sqrt(225+100+100)=20.6.
        paint_rect(&mut pixels, w, 10, 10, 4, 4, [240, 10, 10]);
        let exact_only = find_color_in_bgra(&pixels, w, h, &query()).unwrap();
        assert_eq!(exact_only.matches.len(), 1); // tolerance 24 includes it
        let mut tight = query();
        tight.tolerance = 10;
        assert!(find_color_in_bgra(&pixels, w, h, &tight).unwrap().matches.is_empty());
        tight.tolerance = 21;
        assert_eq!(find_color_in_bgra(&pixels, w, h, &tight).unwrap().matches.len(), 1);

        let mut q = query();
        q.min_pixels = 17; // blob has 16 px
        assert!(find_color_in_bgra(&pixels, w, h, &q).unwrap().matches.is_empty());
        q.min_pixels = 16;
        assert_eq!(find_color_in_bgra(&pixels, w, h, &q).unwrap().matches.len(), 1);
    }

    #[test]
    fn no_match_and_stride_two() {
        let (w, h) = (20u32, 20u32);
        let pixels = blank(w, h);
        let result = find_color_in_bgra(&pixels, w, h, &query()).unwrap();
        assert!(result.matches.is_empty());
        assert_eq!(result.matched_pixels, 0);
        assert_eq!(result.sampled, 400);

        let mut with_blob = blank(w, h);
        paint_rect(&mut with_blob, w, 4, 4, 8, 8, RED);
        let mut q = query();
        q.stride = 2;
        q.min_pixels = 4;
        let strided = find_color_in_bgra(&with_blob, w, h, &q).unwrap();
        assert_eq!(strided.sampled, 100);
        assert_eq!(strided.matches.len(), 1);
        assert_eq!(strided.matches[0].pixels, 16); // every second pixel of the 8x8 block
        assert_eq!((strided.matches[0].x, strided.matches[0].y), (7, 7));
    }

    #[test]
    fn rejects_truncated_buffers() {
        let err = find_color_in_bgra(&[0u8; 16], 10, 10, &query()).unwrap_err();
        assert_eq!(err.code, "GUI_CAPTURE_FAILED");
    }

    #[test]
    fn color_query_json_defaults_and_validation() {
        let q = ColorQuery::from_json(&serde_json::json!({ "rgb": [255, 0, 0] })).unwrap();
        assert_eq!(q.rgb, RED);
        assert_eq!(q.tolerance, DEFAULT_TOLERANCE);
        assert_eq!(q.min_pixels, DEFAULT_MIN_PIXELS);
        assert_eq!(q.cluster_radius, DEFAULT_CLUSTER_RADIUS);
        assert_eq!(q.prefer, Prefer::Largest);
        assert_eq!(q.max_results, DEFAULT_MAX_RESULTS);
        assert_eq!(q.stride, 1);
        assert!(q.roi.is_none());

        let full = ColorQuery::from_json(&serde_json::json!({
            "rgb": [1, 2, 3], "tolerance": 0, "minPixels": 1, "clusterRadius": 2,
            "prefer": "nearest_center", "maxResults": 32, "stride": 2,
            "roi": { "x": 1, "y": 2, "width": 3, "height": 4 }
        })).unwrap();
        assert_eq!(full.roi, Some(Roi { x: 1, y: 2, width: 3, height: 4 }));
        assert_eq!(full.prefer, Prefer::NearestCenter);

        for bad in [
            serde_json::json!({}),
            serde_json::json!({ "rgb": [255, 0] }),
            serde_json::json!({ "rgb": [256, 0, 0] }),
            serde_json::json!({ "rgb": [0, 0, 0], "tolerance": 300 }),
            serde_json::json!({ "rgb": [0, 0, 0], "minPixels": 0 }),
            serde_json::json!({ "rgb": [0, 0, 0], "clusterRadius": 0 }),
            serde_json::json!({ "rgb": [0, 0, 0], "clusterRadius": 999 }),
            serde_json::json!({ "rgb": [0, 0, 0], "prefer": "biggest" }),
            serde_json::json!({ "rgb": [0, 0, 0], "maxResults": 100 }),
            serde_json::json!({ "rgb": [0, 0, 0], "stride": 3 }),
            serde_json::json!({ "rgb": [0, 0, 0], "roi": { "x": 0, "y": 0, "width": 0, "height": 4 } }),
            serde_json::json!({ "rgb": [0, 0, 0], "roi": { "x": -1, "y": 0, "width": 4, "height": 4 } }),
        ] {
            let err = ColorQuery::from_json(&bad).unwrap_err();
            assert_eq!(err.code, "INVALID_ARGUMENT", "{:?}", bad);
        }
    }

    // -----------------------------------------------------------------------
    // uia_find matcher
    // -----------------------------------------------------------------------

    fn node(name: &str, kind: &str, x: i32, y: i32, w: i32, h: i32) -> UiaNode {
        UiaNode {
            name: name.to_string(),
            control_type: kind.to_string(),
            x,
            y,
            width: w,
            height: h,
            enabled: true,
            offscreen: false,
            is_password: false,
        }
    }

    fn uia_query(name: Option<&str>) -> UiaQuery {
        UiaQuery {
            name: name.map(|s| s.to_string()),
            exact: false,
            control_type: None,
            window_id: None,
            max_results: 5,
        }
    }

    #[test]
    fn control_type_name_and_id_roundtrip() {
        assert_eq!(control_type_id("Button"), Some(50000));
        assert_eq!(control_type_id("split_button"), Some(50031));
        assert_eq!(control_type_id("50020"), Some(50020));
        assert_eq!(control_type_id("not-a-control"), None);
        assert_eq!(control_type_id("99999"), None);
        assert_eq!(control_type_name(50000), "button");
        assert_eq!(control_type_name(12345), "unknown");
    }

    #[test]
    fn matches_by_name_case_insensitively_and_exact_mode() {
        let nodes = vec![
            node("Save As", "button", 10, 20, 80, 30),
            node("Save", "button", 100, 20, 60, 30),
            node("Cancel", "button", 170, 20, 60, 30),
        ];
        let partial = match_uia_nodes(&nodes, &uia_query(Some("save")));
        assert_eq!(partial.len(), 2);
        // Exact name beats prefix even when the prefix control sits further left / higher up.
        assert_eq!(partial[0].name, "Save");
        assert_eq!(partial[1].name, "Save As");

        let mut exact = uia_query(Some("Save"));
        exact.exact = true;
        let exact_matches = match_uia_nodes(&nodes, &exact);
        assert_eq!(exact_matches.len(), 1);
        assert_eq!(exact_matches[0].name, "Save");
        assert_eq!((exact_matches[0].center_x, exact_matches[0].center_y), (130, 35));
        assert_eq!((exact_matches[0].x, exact_matches[0].y, exact_matches[0].width, exact_matches[0].height), (100, 20, 60, 30));
    }

    #[test]
    fn filters_by_control_type_and_skips_hidden_disabled_or_empty() {
        let mut hidden = node("Save hidden", "button", 0, 0, 50, 20);
        hidden.offscreen = true;
        let mut disabled = node("Save disabled", "button", 0, 40, 50, 20);
        disabled.enabled = false;
        let empty = node("Save zero", "button", 0, 60, 0, 20);
        let nodes = vec![
            node("Save", "button", 10, 10, 40, 20),
            node("Save label", "text", 10, 80, 40, 20),
            hidden,
            disabled,
            empty,
        ];
        let mut q = uia_query(Some("save"));
        q.control_type = control_type_id("Button");
        let found = match_uia_nodes(&nodes, &q);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "Save");
        assert_eq!(found[0].control_type, "button");

        let texts = match_uia_nodes(&nodes, &uia_query(Some("save label")));
        assert_eq!(texts.len(), 1);
        assert_eq!(texts[0].control_type, "text");
    }

    #[test]
    fn keeps_password_flag_and_never_reads_values() {
        let mut password = node("Password", "edit", 5, 5, 100, 24);
        password.is_password = true;
        let nodes = vec![password, node("OK", "button", 200, 200, 60, 30)];
        let found = match_uia_nodes(&nodes, &uia_query(Some("password")));
        assert_eq!(found.len(), 1);
        assert!(found[0].is_password);
        assert_eq!(found[0].control_type, "edit");
    }

    #[test]
    fn caps_results_and_sorts_deterministically() {
        let nodes: Vec<UiaNode> = (0..8)
            .map(|i| node(&format!("Item {}", i), "listitem", 50 - i * 3, i * 10, 30, 8))
            .collect();
        let mut q = uia_query(Some("item"));
        q.max_results = 3;
        let found = match_uia_nodes(&nodes, &q);
        assert_eq!(found.len(), 3);
        assert_eq!(found.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(), vec!["Item 0", "Item 1", "Item 2"]);
    }

    #[test]
    fn korean_calculator_exact_name_beats_longer_substring_even_when_it_sits_later() {
        // Windows Calculator (ko-KR): "메모리 값 더하기" / "모든 메모리 지우기" sit above the
        // operator buttons, so positional ordering alone picked the wrong control.
        let nodes = vec![
            node("메모리 값 더하기", "button", 10, 10, 80, 30),
            node("모든 메모리 지우기", "button", 10, 50, 80, 30),
            node("메모리 지우기", "button", 10, 90, 80, 30),
            node("더하기", "button", 300, 400, 60, 40),
            node("지우기", "button", 240, 400, 60, 40),
            node("일치", "button", 360, 500, 60, 40),
            node("7", "button", 100, 420, 60, 40),
        ];
        let add = match_uia_nodes(&nodes, &uia_query(Some("더하기")));
        assert_eq!(add.len(), 2);
        assert_eq!(add[0].name, "더하기", "exact '더하기' must outrank '메모리 값 더하기'");
        assert_eq!(add[1].name, "메모리 값 더하기");
        assert_eq!((add[0].center_x, add[0].center_y), (330, 420));

        let clear = match_uia_nodes(&nodes, &uia_query(Some("지우기")));
        assert_eq!(clear[0].name, "지우기", "exact '지우기' must outrank '모든 메모리 지우기'/'메모리 지우기'");
        assert_eq!(clear.len(), 3);
        // Inside the substring tier the shorter name wins over position.
        assert_eq!(clear[1].name, "메모리 지우기");
        assert_eq!(clear[2].name, "모든 메모리 지우기");

        let equals = match_uia_nodes(&nodes, &uia_query(Some("일치")));
        assert_eq!(equals.len(), 1);
        assert_eq!(equals[0].name, "일치");
        assert_eq!((equals[0].center_x, equals[0].center_y), (390, 520));
    }

    #[test]
    fn match_ranking_orders_exact_then_prefix_then_substring_with_tiebreaks() {
        let nodes = vec![
            node("Quick Save Report", "button", 10, 10, 60, 20), // substring
            node("Save As", "button", 10, 40, 60, 20),           // prefix
            node("SAVE", "button", 10, 70, 60, 20),              // case-insensitive exact
            node("Save", "button", 10, 100, 60, 20),             // ordinal exact
            node("Save", "text", 10, 130, 60, 20),               // same name, non-interactive
            node("Saved", "button", 10, 160, 60, 20),            // prefix, longer
        ];
        let mut full = uia_query(Some("Save"));
        full.max_results = 10;
        let found = match_uia_nodes(&nodes, &full);
        let names: Vec<&str> = found.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, vec!["Save", "Save", "SAVE", "Saved", "Save As", "Quick Save Report"]);
        // Ordinal exact first; for the same length/interactive kind the button beats the text.
        assert_eq!(found[0].control_type, "button");
        assert_eq!(found[1].control_type, "text");
        assert_eq!(found[2].name, "SAVE");
        // Inside the prefix tier the shorter name wins over position.
        assert_eq!(found[3].name, "Saved");
        assert_eq!(found[4].name, "Save As");
        assert_eq!(found[5].name, "Quick Save Report");
        // maxResults still caps the ranked list after ordering.
        let mut q = uia_query(Some("Save"));
        q.max_results = 2;
        let capped = match_uia_nodes(&nodes, &q);
        assert_eq!(capped.len(), 2);
        assert_eq!(capped[0].name, "Save");
        assert_eq!(capped[1].name, "Save");
        assert_eq!(capped[1].control_type, "text");
        // exact:true still accepts only an exact (case-insensitive) name.
        let mut exact = uia_query(Some("Save"));
        exact.exact = true;
        assert_eq!(match_uia_nodes(&nodes, &exact).iter().map(|m| m.name.as_str()).collect::<Vec<_>>(), vec!["Save", "Save", "SAVE"]);
    }

    #[test]
    fn interactive_control_type_beats_decorative_label_with_the_same_exact_name() {
        let nodes = vec![
            node("더하기", "text", 10, 10, 60, 20),
            node("더하기", "button", 300, 400, 60, 40),
        ];
        let found = match_uia_nodes(&nodes, &uia_query(Some("더하기")));
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].control_type, "button");
        assert_eq!(found[1].control_type, "text");
    }

    #[test]
    fn uia_list_summary_is_interactive_bounded_deduped_and_masks_passwords() {
        let mut secret = node("비밀번호", "edit", 10, 10, 100, 24);
        secret.is_password = true;
        let mut hidden = node("숨김", "button", 0, 0, 40, 20);
        hidden.offscreen = true;
        let mut disabled = node("비활성", "button", 0, 0, 40, 20);
        disabled.enabled = false;
        let nodes = vec![
            secret,
            node("계산기", "window", 0, 0, 400, 600),
            node("표준", "text", 0, 0, 80, 20),
            node("더하기", "button", 300, 400, 60, 40),
            node("더하기", "button", 300, 400, 60, 40), // duplicate control
            node("7", "button", 100, 420, 60, 40),
            node("  일치  ", "button", 360, 500, 60, 40),
            hidden,
            disabled,
        ];
        let summary = summarize_uia_nodes(&nodes, &UiaListQuery { window_id: None, max_controls: 40, include_bounds: false });
        let names: Vec<&str> = summary.controls.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["[password]", "더하기", "7", "일치"]);
        assert_eq!(summary.total, 4);
        assert!(!summary.truncated);
        assert_eq!(summary.controls[0].control_type, "edit");
        assert!(summary.controls[0].is_password);
        assert!(!names.iter().any(|name| name.contains("비밀번호")), "password field names are masked");

        // Count cap.
        let capped = summarize_uia_nodes(&nodes, &UiaListQuery { window_id: None, max_controls: 2, include_bounds: false });
        assert_eq!(capped.controls.len(), 2);
        assert_eq!(capped.total, 4);
        assert!(capped.truncated);

        // Byte cap: many long names stop before the byte budget is exceeded.
        let long_nodes: Vec<UiaNode> = (0..30)
            .map(|i| node(&format!("{}{}", "가".repeat(78), i), "button", 0, i * 10, 50, 8))
            .collect();
        let byte_capped = summarize_uia_nodes(&long_nodes, &UiaListQuery { window_id: None, max_controls: 64, include_bounds: false });
        assert_eq!(byte_capped.controls.len(), 30);
        let many_long: Vec<UiaNode> = (0..600)
            .map(|i| node(&format!("{}{:03}", "가".repeat(76), i), "button", 0, i * 10, 50, 8))
            .collect();
        let byte_capped = summarize_uia_nodes(&many_long, &UiaListQuery { window_id: None, max_controls: 512, include_bounds: false });
        assert!(byte_capped.controls.len() < 600);
        assert!(byte_capped.truncated);
        let estimated: usize = byte_capped.controls.iter().map(|c| c.name.len() + c.control_type.len() + 32).sum();
        assert!(estimated <= MAX_UIA_LIST_BYTES);
        // Long names are clipped to 80 characters.
        assert!(byte_capped.controls.iter().all(|c| c.name.chars().count() <= MAX_UIA_SUMMARY_NAME_CHARS));
    }

    #[test]
    fn uia_list_query_json_defaults_and_validation() {
        let q = UiaListQuery::from_json(&serde_json::json!({})).unwrap();
        assert_eq!(q.window_id, None);
        assert_eq!(q.max_controls, DEFAULT_UIA_LIST_MAX_CONTROLS);
        assert_eq!(q.include_bounds, false);
        let full = UiaListQuery::from_json(&serde_json::json!({ "windowId": "123456", "maxControls": 512, "includeBounds": true })).unwrap();
        assert_eq!(full.window_id.as_deref(), Some("123456"));
        assert_eq!(full.max_controls, 512);
        assert_eq!(full.include_bounds, true);
        for bad in [
            serde_json::json!({ "windowId": "abc" }),
            serde_json::json!({ "maxControls": 0 }),
            serde_json::json!({ "maxControls": 513 }),
            serde_json::json!({ "maxControls": "ten" }),
            serde_json::json!({ "includeBounds": "yes" }),
        ] {
            let err = UiaListQuery::from_json(&bad).unwrap_err();
            assert_eq!(err.code, "INVALID_ARGUMENT", "{:?}", bad);
        }
    }

    #[test]
    fn uia_query_json_validation() {
        let q = UiaQuery::from_json(&serde_json::json!({ "name": "Save", "exact": true, "controlType": "Button", "windowId": "123456" })).unwrap();
        assert_eq!(q.name.as_deref(), Some("Save"));
        assert!(q.exact);
        assert_eq!(q.control_type, Some(50000));
        assert_eq!(q.window_id.as_deref(), Some("123456"));
        assert_eq!(q.max_results, DEFAULT_UIA_MAX_RESULTS);

        let by_type = UiaQuery::from_json(&serde_json::json!({ "controlType": "edit" })).unwrap();
        assert!(by_type.name.is_none());
        assert_eq!(by_type.control_type, Some(50004));

        for bad in [
            serde_json::json!({}),
            serde_json::json!({ "name": "" }),
            serde_json::json!({ "name": "x".repeat(300) }),
            serde_json::json!({ "name": "Save", "exact": "yes" }),
            serde_json::json!({ "name": "Save", "controlType": "notacontrol" }),
            serde_json::json!({ "name": "Save", "windowId": "abc" }),
            serde_json::json!({ "name": "Save", "maxResults": 50 }),
        ] {
            let err = UiaQuery::from_json(&bad).unwrap_err();
            assert_eq!(err.code, "INVALID_ARGUMENT", "{:?}", bad);
        }
    }
}
