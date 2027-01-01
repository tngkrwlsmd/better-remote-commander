//! Screen capture: DXGI Desktop Duplication with a safe GDI BitBlt fallback, hashed and encoded.
use std::time::Instant;

use crate::encode::{bgra_to_bgr24, encode_bgr24};
use crate::hash::{frame_id, sha256_hex};
use crate::protocol::HelperError;
use crate::rect::{normalize_dirty_rects, normalize_redact_rects, paint_redaction_rects, Rect};

const MAX_DIRTY_RECTS: usize = 64;

/// Sample grid used by `is_black_frame` (columns x rows across the whole frame).
const BLACK_SAMPLE_COLS: usize = 64;
const BLACK_SAMPLE_ROWS: usize = 36;

/// True when every sampled pixel of a BGRA frame is pure black (R=G=B=0; alpha is ignored).
/// Right after `DuplicateOutput` on Windows 11 the first Desktop Duplication frame can be an
/// all-zero buffer before the compositor has drawn the desktop; the helper uses this detector to
/// discard that frame, wait briefly for a real one, and fall back to GDI BitBlt when none arrives.
pub fn is_black_frame(pixels: &[u8], width: u32, height: u32) -> bool {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 || pixels.len() < w.saturating_mul(h).saturating_mul(4) {
        return true;
    }
    let cols = w.min(BLACK_SAMPLE_COLS);
    let rows = h.min(BLACK_SAMPLE_ROWS);
    for row in 0..rows {
        let y = if rows > 1 { row * (h - 1) / (rows - 1) } else { 0 };
        for col in 0..cols {
            let x = if cols > 1 { col * (w - 1) / (cols - 1) } else { 0 };
            let offset = (y * w + x) * 4;
            if pixels[offset] != 0 || pixels[offset + 1] != 0 || pixels[offset + 2] != 0 {
                return false;
            }
        }
    }
    true
}

/// Holds a desktop frame consumed by `probe()` (the zero-wait DXGI peek) until the next
/// `capture()` takes it.
///
/// `peek_change()` calls `AcquireNextFrame(0)` + `ReleaseFrame()` to answer "did the desktop
/// change?". Previously that discarded the only copy of the new frame, so a `capture()` right
/// after a `probe()` that reported `changed: true` timed out (`Grab::Unchanged`) and returned the
/// stale pre-change cache. Now the grabbed pixels are stashed here and `grab()` takes them before
/// asking DXGI for another frame, so probe → capture always returns the new frame. Generic so the
/// hand-off is unit-tested on every OS.
pub struct ConsumedFrames<T> {
    pending: Option<T>,
}

impl<T> Default for ConsumedFrames<T> {
    fn default() -> Self {
        Self { pending: None }
    }
}

impl<T> ConsumedFrames<T> {
    pub fn new() -> Self {
        Self { pending: None }
    }

    pub fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Record one zero-wait peek: `peeked` is `Some(frame)` when a new desktop frame was consumed.
    /// Returns whether the desktop changed since the last capture.
    pub fn record_peek(&mut self, peeked: Option<T>) -> bool {
        if let Some(frame) = peeked {
            self.pending = Some(frame);
            return true;
        }
        self.pending.is_some()
    }

    /// `capture()`: hand out the frame stashed by the last peek before asking DXGI for another.
    pub fn take(&mut self) -> Option<T> {
        self.pending.take()
    }
}

struct EncodedCache {
    key: String,
    bytes: Vec<u8>,
}

struct FrameCache {
    width: u32,
    height: u32,
    /// SHA-256 of the raw (unredacted) desktop pixels, used only to detect desktop changes.
    raw_hash: String,
    /// SHA-256 of the frame returned by the most recent capture (redacted when privacy boxes apply).
    screen_hash: String,
    frame_id: String,
    pixels: Vec<u8>,
    encoded: Option<EncodedCache>,
}

pub struct CaptureResult {
    pub width: u32,
    pub height: u32,
    pub screen_hash: String,
    pub frame_id: String,
    pub changed: bool,
    pub dirty: Vec<Rect>,
    pub format: String,
    pub mime: String,
    pub quality: u8,
    pub include_image: bool,
    pub has_payload: bool,
    pub payload: Option<Vec<u8>>,
    pub payload_bytes: usize,
    pub cached: bool,
    pub source: &'static str,
    pub capture_ms: f64,
    pub encode_ms: f64,
    pub total_ms: f64,
    /// True when the capture was made under a privacy redaction request (even with zero boxes).
    pub redaction_applied: bool,
    /// Normalized opaque-box rectangles painted into the frame before hashing/encoding.
    pub redaction_rects: Vec<Rect>,
    pub redaction_fingerprint: String,
}

/// Stable fingerprint of the applied redaction rectangles: two captures with the same boxes share
/// the encoded cache entry, and an unredacted capture can never reuse a redacted JPEG (or the
/// reverse). Order-independent so UIA scan order does not defeat the cache.
#[cfg_attr(all(not(windows), not(test)), allow(dead_code))]
fn redaction_fingerprint(rects: &[Rect]) -> String {
    if rects.is_empty() {
        return "privacy-empty".to_string();
    }
    let mut lines: Vec<String> = rects
        .iter()
        .map(|r| format!("{}x{}@{},{}", r.width, r.height, r.x, r.y))
        .collect();
    lines.sort();
    lines.dedup();
    format!("privacy:{}", sha256_hex(lines.join(";").as_bytes()))
}

#[cfg_attr(all(not(windows), not(test)), allow(dead_code))]
fn encode_cache_key(format: &str, quality: u8, redaction_fp: &str) -> String {
    format!("{}:{}:r:{}", format, quality, redaction_fp)
}

pub struct Capture {
    #[cfg(windows)]
    dxgi: Option<dxgi::DxgiDuplicator>,
    last: Option<FrameCache>,
}

impl Default for Capture {
    fn default() -> Self {
        Self {
            #[cfg(windows)]
            dxgi: None,
            last: None,
        }
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
enum Grab {
    Frame { width: u32, height: u32, pixels: Vec<u8>, dirty_raw: Vec<(i32, i32, i32, i32)> },
    Unchanged,
    /// The duplicator only produced all-black first frame(s); fall back to GDI for this capture
    /// while keeping the duplicator alive so the next desktop change yields a real DXGI frame.
    Black(String),
    Failed(String),
}

impl Capture {
    /// Last captured frame's (frameId, screenHash) without capturing again.
    pub fn last_frame(&self) -> Option<(String, String)> {
        self.last.as_ref().map(|l| (l.frame_id.clone(), l.screen_hash.clone()))
    }

    /// Pixels of the last captured frame (top-down BGRA) for local reflex scans (`find_color`).
    /// Call `capture(..., include_image=false)` first to refresh the frame without encoding.
    pub fn scan_pixels(&self) -> Option<(&[u8], u32, u32)> {
        self.last.as_ref().map(|last| (last.pixels.as_slice(), last.width, last.height))
    }

    /// Cheap desktop-change check for `probe` (no encoding). A frame consumed by the peek is kept
    /// for the next `capture()` so `probe` → `capture` never returns the stale cache.
    /// Returns None when no duplication is active (before the first capture).
    pub fn pending_change(&mut self) -> Option<bool> {
        #[cfg(not(windows))]
        {
            return None;
        }
        #[cfg(windows)]
        {
            self.dxgi.as_mut().and_then(|d| d.peek_change())
        }
    }

    /// Capture the primary screen. `format` is `jpeg` (default) or `png`; `quality` is 1-100.
    ///
    /// `redaction`: `None` for an ordinary capture, or `Some(raw_rects)` for a privacy-protected
    /// capture (`raw_rects` are screen-pixel `(left, top, right, bottom)` boxes, clamped to the
    /// frame; an empty slice still marks the capture as privacy-protected). Solid opaque black
    /// rectangles are painted over the boxes in the BGRA framebuffer BEFORE hashing and WIC JPEG
    /// encoding, so neither the encoded image nor `screenHash`/`frameId` reveals masked pixels.
    pub fn capture(
        &mut self,
        format: &str,
        quality: u8,
        include_image: bool,
        redaction: Option<&[(i32, i32, i32, i32)]>,
    ) -> Result<CaptureResult, HelperError> {
        #[cfg(not(windows))]
        {
            let _ = (format, quality, include_image, redaction);
            return Err(HelperError::new("GUI_UNSUPPORTED", "screen capture requires the Windows helper"));
        }
        #[cfg(windows)]
        {
            let total_start = Instant::now();
            let format = if format.eq_ignore_ascii_case("png") { "png" } else { "jpeg" };
            let mime = if format == "png" { "image/png" } else { "image/jpeg" };
            let quality = quality.clamp(1, 100);

            let capture_start = Instant::now();
            let mut source: &'static str = "dxgi";
            let mut new_frame: Option<(u32, u32, Vec<u8>, Vec<(i32, i32, i32, i32)>)> = None;
            let mut unchanged_from_dxgi = false;

            if self.dxgi.is_none() {
                self.dxgi = dxgi::init().ok();
            }
            if let Some(duplicator) = self.dxgi.as_mut() {
                match duplicator.grab() {
                    Grab::Frame { width, height, pixels, dirty_raw } => {
                        new_frame = Some((width, height, pixels, dirty_raw));
                    }
                    Grab::Unchanged => unchanged_from_dxgi = true,
                    Grab::Black(reason) => {
                        eprintln!("brc-gui-helper: dxgi returned a black frame, using gdi for this capture: {}", reason);
                    }
                    Grab::Failed(reason) => {
                        eprintln!("brc-gui-helper: dxgi fallback to gdi: {}", reason);
                        // Desktop duplication can fail persistently (locked desktop, exclusive app,
                        // driver reset). Drop it so the next capture re-initialises and fall back to GDI.
                        self.dxgi = None;
                    }
                }
            }
            if new_frame.is_none() && !unchanged_from_dxgi {
                source = "gdi";
                let (w, h, pixels) = gdi::grab()?;
                new_frame = Some((w, h, pixels, vec![(0, 0, w as i32, h as i32)]));
            }
            let capture_ms = capture_start.elapsed().as_secs_f64() * 1000.0;

            if new_frame.is_none() {
                // DXGI reported no desktop change: reuse the cached hash and pixels.
                if self.last.is_none() {
                    source = "gdi";
                    let (w, h, pixels) = gdi::grab()?;
                    new_frame = Some((w, h, pixels, vec![(0, 0, w as i32, h as i32)]));
                }
            }

            let prev_returned = self.last.as_ref().map(|l| l.screen_hash.clone()).unwrap_or_default();
            let (width, height, raw_hash, raw_changed, dxgi_dirty) = if let Some((w, h, pixels, dirty_raw)) = new_frame {
                let raw_hash = sha256_hex(&pixels);
                let raw_changed = self.last.as_ref().map(|l| l.raw_hash != raw_hash).unwrap_or(true);
                let dirty = if !raw_changed {
                    Vec::new()
                } else if dirty_raw.is_empty() {
                    vec![Rect { x: 0, y: 0, width: w as i32, height: h as i32 }]
                } else {
                    normalize_dirty_rects(&dirty_raw, w as i32, h as i32, MAX_DIRTY_RECTS)
                };
                self.last = Some(FrameCache {
                    width: w,
                    height: h,
                    raw_hash: raw_hash.clone(),
                    screen_hash: String::new(),
                    frame_id: String::new(),
                    pixels,
                    encoded: None,
                });
                (w, h, raw_hash, raw_changed, dirty)
            } else {
                let last = self.last.as_ref().ok_or_else(|| HelperError::new("GUI_CAPTURE_FAILED", "no frame available"))?;
                (last.width, last.height, last.raw_hash.clone(), false, Vec::new())
            };

            // Privacy redaction: normalize boxes against this frame, then paint them into a copy
            // of the raw pixels so the cached raw frame stays reusable for unredacted captures.
            let redaction_applied = redaction.is_some();
            let redact_rects: Vec<Rect> = match redaction {
                Some(raw) if !raw.is_empty() => normalize_redact_rects(raw, width as i32, height as i32),
                _ => Vec::new(),
            };
            let redaction_fp = redaction_fingerprint(&redact_rects);
            let redacted_pixels: Option<Vec<u8>> = if redact_rects.is_empty() {
                None
            } else {
                let last = self.last.as_ref().ok_or_else(|| HelperError::new("GUI_CAPTURE_FAILED", "no frame available"))?;
                let mut copy = last.pixels.clone();
                paint_redaction_rects(&mut copy, width, height, &redact_rects);
                Some(copy)
            };
            // The returned hash covers what the caller will actually see (redacted pixels when a
            // privacy box applies), and `changed` compares against the previous returned frame.
            let screen_hash = match &redacted_pixels {
                Some(redacted) => sha256_hex(redacted),
                None => raw_hash,
            };
            let frame_id = frame_id(&screen_hash);
            let changed = prev_returned != screen_hash;
            let dirty = if changed {
                if !dxgi_dirty.is_empty() {
                    dxgi_dirty
                } else if raw_changed {
                    vec![Rect { x: 0, y: 0, width: width as i32, height: height as i32 }]
                } else {
                    // Only the privacy boxes changed; the redacted regions are the change.
                    redact_rects.clone()
                }
            } else {
                Vec::new()
            };
            if let Some(last) = self.last.as_mut() {
                last.screen_hash = screen_hash.clone();
                last.frame_id = frame_id.clone();
            }

            let encode_start = Instant::now();
            let mut encode_ms = 0.0;
            let mut cached = false;
            let mut has_payload = false;
            let mut payload: Option<Vec<u8>> = None;
            let mut payload_bytes = 0usize;
            // Redacted and unredacted frames never share an encoded cache entry.
            let key = encode_cache_key(format, quality, &redaction_fp);
            if include_image {
                let cached_bytes = self.last.as_ref().and_then(|l| {
                    if let Some(enc) = l.encoded.as_ref() {
                        if enc.key == key {
                            return Some(enc.bytes.clone());
                        }
                    }
                    None
                });
                if let Some(bytes) = cached_bytes {
                    cached = true;
                    has_payload = true;
                    payload_bytes = bytes.len();
                    payload = Some(bytes);
                } else {
                    let last = self.last.as_ref().ok_or_else(|| HelperError::new("GUI_CAPTURE_FAILED", "no frame available"))?;
                    let pixels_for_encode: &[u8] = redacted_pixels.as_deref().unwrap_or(&last.pixels);
                    let bgr = bgra_to_bgr24(pixels_for_encode, width, height);
                    let bytes = encode_bgr24(&bgr, width, height, format, quality)?;
                    encode_ms = encode_start.elapsed().as_secs_f64() * 1000.0;
                    payload_bytes = bytes.len();
                    has_payload = true;
                    if let Some(last) = self.last.as_mut() {
                        last.encoded = Some(EncodedCache { key: key.clone(), bytes: bytes.clone() });
                    }
                    payload = Some(bytes);
                }
            }
            let total_ms = total_start.elapsed().as_secs_f64() * 1000.0;
            Ok(CaptureResult {
                width,
                height,
                screen_hash,
                frame_id,
                changed,
                dirty,
                format: format.to_string(),
                mime: mime.to_string(),
                quality,
                include_image,
                has_payload,
                payload,
                payload_bytes,
                cached,
                source,
                capture_ms,
                encode_ms,
                total_ms,
                redaction_applied,
                redaction_rects: redact_rects,
                redaction_fingerprint: redaction_fp,
            })
        }
    }
}

#[cfg(windows)]
mod dxgi {
    use super::{is_black_frame, ConsumedFrames, Grab};
    use windows::core::Interface;
    use windows::Win32::Foundation::{HMODULE, RECT};
    use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL, D3D_FEATURE_LEVEL_10_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_11_0};
    use windows::Win32::Graphics::Direct3D11::{D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_SDK_VERSION};
    use windows::Win32::Graphics::Dxgi::{
        IDXGIAdapter, IDXGIDevice, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource, DXGI_ERROR_ACCESS_LOST,
        DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
    };

    /// How long the single black-frame retry waits for a replacement desktop frame.
    const BLACK_RETRY_WAIT_MS: u32 = 120;

    pub struct DxgiDuplicator {
        _device: ID3D11Device,
        _context: Option<ID3D11DeviceContext>,
        duplication: IDXGIOutputDuplication,
        width: u32,
        height: u32,
        /// One black-frame retry per duplicator: on a static desktop no replacement frame arrives,
        /// so waiting again on every capture would just add latency.
        black_retry_used: bool,
        /// Frame consumed by `probe()` (zero-wait peek), kept for the next `capture()`.
        consumed: ConsumedFrames<(Vec<u8>, Vec<(i32, i32, i32, i32)>)>,
    }

    enum Acquired {
        Frame { pixels: Vec<u8>, dirty_raw: Vec<(i32, i32, i32, i32)> },
        Timeout,
        Fatal(String),
    }

    fn create() -> Result<DxgiDuplicator, String> {
        unsafe {
            let mut device: Option<ID3D11Device> = None;
            let mut feature = D3D_FEATURE_LEVEL::default();
            let mut context: Option<ID3D11DeviceContext> = None;
            let levels = [D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_10_0];
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                Some(&levels),
                D3D11_SDK_VERSION,
                Some(&mut device),
                Some(&mut feature),
                Some(&mut context),
            )
            .map_err(|e| format!("D3D11CreateDevice failed: {}", e))?;
            let device = device.ok_or_else(|| "D3D11CreateDevice returned no device".to_string())?;
            let dxgi_device: IDXGIDevice = device.cast().map_err(|e| format!("IDXGIDevice cast failed: {}", e))?;
            let adapter: IDXGIAdapter = dxgi_device.GetAdapter().map_err(|e| format!("GetAdapter failed: {}", e))?;
            let output = adapter.EnumOutputs(0).map_err(|e| format!("EnumOutputs(0) failed: {}", e))?;
            let output1: IDXGIOutput1 = output.cast().map_err(|e| format!("IDXGIOutput1 cast failed: {}", e))?;
            let duplication = output1.DuplicateOutput(&device).map_err(|e| format!("DuplicateOutput failed: {}", e))?;
            let desc = duplication.GetDesc();
            let width = desc.ModeDesc.Width;
            let height = desc.ModeDesc.Height;
            if width == 0 || height == 0 {
                return Err("desktop duplication reported an empty mode".into());
            }
            Ok(DxgiDuplicator {
                _device: device,
                _context: context,
                duplication,
                width,
                height,
                black_retry_used: false,
                consumed: ConsumedFrames::new(),
            })
        }
    }

    pub fn init() -> Result<DxgiDuplicator, String> {
        create()
    }

    impl DxgiDuplicator {
        /// Zero-wait desktop-change peek for `probe`. When a new frame is pending it is copied
        /// out now and kept in `consumed` so the following `capture()` returns this fresh frame
        /// instead of the stale pre-change cache.
        pub fn peek_change(&mut self) -> Option<bool> {
            if self.consumed.has_pending() {
                return Some(true);
            }
            match unsafe { self.acquire(0) } {
                Acquired::Frame { pixels, dirty_raw } => Some(self.consumed.record_peek(Some((pixels, dirty_raw)))),
                Acquired::Timeout => Some(false),
                Acquired::Fatal(_) => None,
            }
        }

        /// Acquire one desktop frame (waiting up to `timeout_ms`), copy its BGRA pixels and
        /// release the surface. Dirty rect metadata is best effort.
        unsafe fn acquire(&mut self, timeout_ms: u32) -> Acquired {
            let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut resource: Option<IDXGIResource> = None;
            match self.duplication.AcquireNextFrame(timeout_ms, &mut info, &mut resource) {
                Ok(()) => {}
                Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => return Acquired::Timeout,
                Err(e) if e.code() == DXGI_ERROR_ACCESS_LOST => return Acquired::Fatal(format!("DXGI access lost: {}", e)),
                Err(e) => return Acquired::Fatal(format!("AcquireNextFrame failed: {}", e)),
            }
            let mut dirty_raw: Vec<(i32, i32, i32, i32)> = Vec::new();
            let mut rects = [RECT::default(); 64];
            let mut required: u32 = 0;
            let buffer_bytes = (rects.len() * std::mem::size_of::<RECT>()) as u32;
            if self.duplication.GetFrameDirtyRects(buffer_bytes, rects.as_mut_ptr(), &mut required).is_ok()
                && required as usize <= buffer_bytes as usize
            {
                let count = (required as usize) / std::mem::size_of::<RECT>();
                for rc in rects.iter().take(count) {
                    dirty_raw.push((rc.left, rc.top, rc.right, rc.bottom));
                }
            }
            let mapped = match self.duplication.MapDesktopSurface() {
                Ok(m) => m,
                Err(e) => {
                    let _ = self.duplication.ReleaseFrame();
                    return Acquired::Fatal(format!("MapDesktopSurface failed: {}", e));
                }
            };
            let width = self.width as usize;
            let height = self.height as usize;
            let pitch = if mapped.Pitch > 0 { mapped.Pitch as usize } else { width * 4 };
            let row_bytes = width * 4;
            let mut pixels = vec![0u8; row_bytes * height];
            if !mapped.pBits.is_null() {
                for y in 0..height {
                    let src = std::slice::from_raw_parts(mapped.pBits.add(y * pitch), row_bytes);
                    let dst = &mut pixels[y * row_bytes..(y + 1) * row_bytes];
                    dst.copy_from_slice(src);
                }
            }
            let _ = self.duplication.UnMapDesktopSurface();
            let _ = self.duplication.ReleaseFrame();
            let _ = &info;
            let _ = resource;
            // Alpha is marked opaque by `grab` only after the black-frame check, so a raw
            // all-zero frame (including alpha) is still detected as black.
            Acquired::Frame { pixels, dirty_raw }
        }

        pub fn grab(&mut self) -> Grab {
            unsafe {
                let mut first = match self.consumed.take() {
                    Some(frame) => frame,
                    None => match self.acquire(0) {
                        Acquired::Timeout => return Grab::Unchanged,
                        Acquired::Fatal(reason) => return Grab::Failed(reason),
                        Acquired::Frame { pixels, dirty_raw } => (pixels, dirty_raw),
                    },
                };
                // DXGI Desktop Duplication can hand out an all-zero first frame right after
                // DuplicateOutput (observed on Windows 11). Discard it, wait briefly once for a
                // real frame, and fall back to GDI when the screen is static or stays black.
                if is_black_frame(&first.0, self.width, self.height) {
                    if !self.black_retry_used {
                        self.black_retry_used = true;
                        match self.acquire(BLACK_RETRY_WAIT_MS) {
                            Acquired::Frame { pixels, dirty_raw } => {
                                if !is_black_frame(&pixels, self.width, self.height) {
                                    first = (pixels, dirty_raw);
                                } else {
                                    return Grab::Black("DXGI returned an all-black frame twice".into());
                                }
                            }
                            Acquired::Timeout => {
                                return Grab::Black("the first DXGI frame was black and no replacement frame arrived".into());
                            }
                            Acquired::Fatal(reason) => return Grab::Failed(reason),
                        }
                    } else {
                        return Grab::Black("DXGI returned an all-black frame".into());
                    }
                }
                for px in first.0.chunks_exact_mut(4) {
                    px[3] = 255;
                }
                Grab::Frame { width: self.width, height: self.height, pixels: first.0, dirty_raw: first.1 }
            }
        }
    }
}

#[cfg(windows)]
mod gdi {
    use crate::protocol::HelperError;
    use windows::Win32::Foundation::{HWND, RECT};
    use windows::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits, ReleaseDC, SelectObject,
        BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, HGDIOBJ, SRCCOPY,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};

    pub fn grab() -> Result<(u32, u32, Vec<u8>), HelperError> {
        unsafe {
            let w = GetSystemMetrics(SM_CXSCREEN).max(0) as i32;
            let h = GetSystemMetrics(SM_CYSCREEN).max(0) as i32;
            if w == 0 || h == 0 {
                return Err(HelperError::new("GUI_CAPTURE_FAILED", "the primary screen reported an empty size"));
            }
            let desktop = HWND::default();
            let screen_dc = GetDC(desktop);
            if screen_dc.is_invalid() {
                return Err(HelperError::new("GUI_CAPTURE_FAILED", "GetDC on the desktop failed (locked or non-interactive desktop)"));
            }
            let mem_dc = CreateCompatibleDC(screen_dc);
            let bitmap = CreateCompatibleBitmap(screen_dc, w, h);
            if mem_dc.is_invalid() || bitmap.is_invalid() {
                let _ = DeleteDC(mem_dc);
                ReleaseDC(desktop, screen_dc);
                return Err(HelperError::new("GUI_CAPTURE_FAILED", "GDI BitBlt setup failed"));
            }
            let old = SelectObject(mem_dc, HGDIOBJ(bitmap.0));
            let blt = BitBlt(mem_dc, 0, 0, w, h, screen_dc, 0, 0, SRCCOPY);
            let mut pixels = vec![0u8; (w as usize) * (h as usize) * 4];
            let mut bmi = BITMAPINFO::default();
            bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            bmi.bmiHeader.biWidth = w;
            bmi.bmiHeader.biHeight = -h; // top-down
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = 0; // BI_RGB
            let mut lines = 0;
            if blt.is_ok() {
                lines = GetDIBits(mem_dc, bitmap, 0, h as u32, Some(pixels.as_mut_ptr() as *mut core::ffi::c_void), &mut bmi, DIB_RGB_COLORS);
            }
            let _ = SelectObject(mem_dc, old);
            let _ = DeleteObject(bitmap);
            let _ = DeleteDC(mem_dc);
            ReleaseDC(desktop, screen_dc);
            if blt.is_err() || lines == 0 {
                return Err(HelperError::new("GUI_CAPTURE_FAILED", "GDI BitBlt could not capture the desktop (locked or secure desktop)"));
            }
            for px in pixels.chunks_exact_mut(4) {
                px[3] = 255;
            }
            let _ = RECT::default();
            Ok((w as u32, h as u32, pixels))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{encode_cache_key, is_black_frame, redaction_fingerprint, ConsumedFrames};
    use crate::rect::Rect;

    #[test]
    fn redaction_fingerprint_is_stable_order_independent_and_separate_from_unredacted() {
        let a = Rect { x: 1, y: 2, width: 3, height: 4 };
        let b = Rect { x: 10, y: 20, width: 30, height: 40 };
        let fp_ab = redaction_fingerprint(&[a, b]);
        let fp_ba = redaction_fingerprint(&[b, a]);
        assert_eq!(fp_ab, fp_ba);
        assert_ne!(fp_ab, redaction_fingerprint(&[a]));
        assert_eq!(redaction_fingerprint(&[]), "privacy-empty");
        assert_ne!(redaction_fingerprint(&[]), fp_ab);
    }

    #[test]
    fn encoded_cache_key_never_mixes_redacted_and_unredacted_frames() {
        let plain = encode_cache_key("jpeg", 75, "none");
        let privacy_empty = encode_cache_key("jpeg", 75, &redaction_fingerprint(&[]));
        let boxed = encode_cache_key("jpeg", 75, &redaction_fingerprint(&[Rect { x: 0, y: 0, width: 5, height: 5 }]));
        assert_ne!(plain, privacy_empty);
        assert_ne!(plain, boxed);
        assert_ne!(privacy_empty, boxed);
        assert_ne!(plain, encode_cache_key("png", 75, "none"));
        assert_ne!(plain, encode_cache_key("jpeg", 80, "none"));
    }

    #[test]
    fn probe_frame_is_kept_for_the_next_capture() {
        let mut consumed: ConsumedFrames<&'static str> = ConsumedFrames::new();
        assert!(!consumed.has_pending());
        // probe(): a pending desktop frame is consumed and reported as changed.
        assert!(consumed.record_peek(Some("new-frame")));
        assert!(consumed.has_pending());
        // capture(): takes the peeked frame instead of the stale pre-change cache.
        assert_eq!(consumed.take(), Some("new-frame"));
        assert!(!consumed.has_pending());
        assert_eq!(consumed.take(), None);
        // Static desktop: probe() reports unchanged and capture reuses its cache.
        assert!(!consumed.record_peek(None));
        assert_eq!(consumed.take(), None);
        // Two probes before one capture: changed stays true and the first consumed frame is kept.
        assert!(consumed.record_peek(Some("frame-a")));
        assert!(consumed.record_peek(None));
        assert_eq!(consumed.take(), Some("frame-a"));
    }

    #[test]
    fn probe_then_capture_returns_the_new_frame_not_the_stale_cache() {
        // Simulates the reported bug: cache holds "old"; the desktop changes to "new"; probe()
        // consumes "new" from DXGI; capture() must hash "new" (changed: true), not "old".
        let mut consumed: ConsumedFrames<&'static str> = ConsumedFrames::new();
        let mut cache: &'static str = "old";
        let mut capture = |consumed: &mut ConsumedFrames<&'static str>, next: Option<&'static str>| -> (&'static str, bool) {
            let frame = consumed.take().or(next).unwrap_or(cache);
            let changed = frame != cache;
            cache = frame;
            (frame, changed)
        };
        // First capture fills the cache.
        assert_eq!(capture(&mut consumed, Some("old")), ("old", false));
        // Desktop changes: probe() reports changed: true without losing the new frame.
        assert!(consumed.record_peek(Some("new")));
        // capture() right after probe() returns the NEW frame, not the stale cache.
        assert_eq!(capture(&mut consumed, None), ("new", true));
        // Unchanged desktop: probe() -> false, capture() -> cached frame, changed: false.
        assert!(!consumed.record_peek(None));
        assert_eq!(capture(&mut consumed, None), ("new", false));
    }

    #[test]
    fn all_zero_frame_is_black() {
        let pixels = vec![0u8; 64 * 48 * 4];
        assert!(is_black_frame(&pixels, 64, 48));
    }

    #[test]
    fn opaque_black_frame_with_alpha_is_still_black() {
        // The real bug: an all-zero RGB frame whose alpha channel was forced to 255.
        let pixels: Vec<u8> = (0..64 * 48).flat_map(|_| [0u8, 0, 0, 255]).collect();
        assert!(is_black_frame(&pixels, 64, 48));
    }

    #[test]
    fn any_non_black_pixel_on_the_sample_grid_is_not_black() {
        let (w, h) = (64u32, 48u32);
        let mut pixels = vec![0u8; (w * h * 4) as usize];
        let offset = 0usize; // top-left corner is always sampled
        pixels[offset] = 1; // a single blue channel step is enough
        assert!(!is_black_frame(&pixels, w, h));

        let mut pixels = vec![0u8; (w * h * 4) as usize];
        let offset = ((h - 1) * w + (w - 1)) as usize * 4; // bottom-right corner
        pixels[offset + 2] = 200;
        assert!(!is_black_frame(&pixels, w, h));
    }

    #[test]
    fn non_square_and_tiny_frames_are_classified() {
        assert!(is_black_frame(&[0, 0, 0, 0], 1, 1));
        assert!(!is_black_frame(&[0, 0, 255, 255], 1, 1));
        let mut pixels = vec![0u8; 1366 * 768 * 4];
        assert!(is_black_frame(&pixels, 1366, 768));
        // A point on the 64x36 sampling grid: col 31 of 64, row 18 of 36.
        let x = 31 * (1366 - 1) / (64 - 1);
        let y = 18 * (768 - 1) / (36 - 1);
        let mid = (y * 1366 + x) * 4;
        pixels[mid + 1] = 90;
        assert!(!is_black_frame(&pixels, 1366, 768));
    }

    #[test]
    fn empty_or_truncated_buffers_are_treated_as_black() {
        assert!(is_black_frame(&[], 10, 10));
        assert!(is_black_frame(&[0u8; 12], 10, 10));
        assert!(is_black_frame(&[1u8; 12], 0, 10));
    }
}
