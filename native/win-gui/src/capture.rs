//! Screen capture: DXGI Desktop Duplication with a safe GDI BitBlt fallback, hashed and encoded.
use std::time::Instant;

use crate::encode::{bgra_to_bgr24, encode_bgr24};
use crate::hash::{frame_id, sha256_hex};
use crate::protocol::HelperError;
use crate::rect::{normalize_dirty_rects, Rect};

const MAX_DIRTY_RECTS: usize = 64;

struct EncodedCache {
    key: String,
    bytes: Vec<u8>,
}

struct FrameCache {
    width: u32,
    height: u32,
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
    Failed(String),
}

impl Capture {
    /// Last captured frame's (frameId, screenHash) without capturing again.
    pub fn last_frame(&self) -> Option<(String, String)> {
        self.last.as_ref().map(|l| (l.frame_id.clone(), l.screen_hash.clone()))
    }

    /// Cheap desktop-change check for `probe` (DXGI dirty metadata only, no encoding).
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
    pub fn capture(&mut self, format: &str, quality: u8, include_image: bool) -> Result<CaptureResult, HelperError> {
        #[cfg(not(windows))]
        {
            let _ = (format, quality, include_image);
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

            let (width, height, screen_hash, changed, dirty) = if let Some((w, h, pixels, dirty_raw)) = new_frame {
                let screen_hash = sha256_hex(&pixels);
                let changed = self.last.as_ref().map(|l| l.screen_hash != screen_hash).unwrap_or(true);
                let dirty = if !changed {
                    Vec::new()
                } else if dirty_raw.is_empty() {
                    vec![Rect { x: 0, y: 0, width: w as i32, height: h as i32 }]
                } else {
                    normalize_dirty_rects(&dirty_raw, w as i32, h as i32, MAX_DIRTY_RECTS)
                };
                let frame_id = frame_id(&screen_hash);
                self.last = Some(FrameCache {
                    width: w,
                    height: h,
                    screen_hash: screen_hash.clone(),
                    frame_id: frame_id.clone(),
                    pixels,
                    encoded: None,
                });
                (w, h, screen_hash, changed, dirty)
            } else {
                let last = self.last.as_ref().ok_or_else(|| HelperError::new("GUI_CAPTURE_FAILED", "no frame available"))?;
                (last.width, last.height, last.screen_hash.clone(), false, Vec::new())
            };

            let encode_start = Instant::now();
            let mut encode_ms = 0.0;
            let mut cached = false;
            let mut has_payload = false;
            let mut payload: Option<Vec<u8>> = None;
            let mut payload_bytes = 0usize;
            let key = format!("{}:{}", format, quality);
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
                    let bgr = bgra_to_bgr24(&last.pixels, width, height);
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
            let frame_id = self.last.as_ref().map(|l| l.frame_id.clone()).unwrap_or_default();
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
            })
        }
    }
}

#[cfg(windows)]
mod dxgi {
    use super::Grab;
    use windows::core::Interface;
    use windows::Win32::Foundation::{HMODULE, RECT};
    use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL, D3D_FEATURE_LEVEL_10_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_11_0};
    use windows::Win32::Graphics::Direct3D11::{D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_SDK_VERSION};
    use windows::Win32::Graphics::Dxgi::{
        IDXGIAdapter, IDXGIDevice, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource, DXGI_ERROR_ACCESS_LOST,
        DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
    };

    pub struct DxgiDuplicator {
        _device: ID3D11Device,
        _context: Option<ID3D11DeviceContext>,
        duplication: IDXGIOutputDuplication,
        width: u32,
        height: u32,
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
            Ok(DxgiDuplicator { _device: device, _context: context, duplication, width, height })
        }
    }

    pub fn init() -> Result<DxgiDuplicator, String> {
        create()
    }

    impl DxgiDuplicator {
        /// Acquire-and-release a pending desktop frame to report whether the screen changed.
        pub fn peek_change(&self) -> Option<bool> {
            unsafe {
                let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
                let mut resource: Option<IDXGIResource> = None;
                match self.duplication.AcquireNextFrame(0, &mut info, &mut resource) {
                    Ok(()) => {
                        let _ = self.duplication.ReleaseFrame();
                        Some(true)
                    }
                    Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => Some(false),
                    Err(_) => None,
                }
            }
        }

        pub fn grab(&mut self) -> Grab {
            unsafe {
                let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
                let mut resource: Option<IDXGIResource> = None;
                match self.duplication.AcquireNextFrame(0, &mut info, &mut resource) {
                    Ok(()) => {}
                    Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => return Grab::Unchanged,
                    Err(e) if e.code() == DXGI_ERROR_ACCESS_LOST => return Grab::Failed(format!("DXGI access lost: {}", e)),
                    Err(e) => return Grab::Failed(format!("AcquireNextFrame failed: {}", e)),
                }
                // Dirty rect metadata is best effort; a failure simply falls back to the full-screen rect.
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
                        return Grab::Failed(format!("MapDesktopSurface failed: {}", e));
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
                        for px in dst.chunks_exact_mut(4) {
                            px[3] = 255;
                        }
                    }
                }
                let _ = self.duplication.UnMapDesktopSurface();
                let _ = self.duplication.ReleaseFrame();
                let _ = &info;
                let _ = resource;
                Grab::Frame { width: self.width, height: self.height, pixels, dirty_raw }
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
