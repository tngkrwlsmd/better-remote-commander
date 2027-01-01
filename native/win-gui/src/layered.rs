//! Shared 32-bit premultiplied-alpha layered window surface.
//!
//! Wraps a top-down 32bpp `CreateDIBSection` bitmap selected into a memory DC and uploads
//! [`cursor_raster::Frame`] pixels with `UpdateLayeredWindow(ULW_ALPHA)` + `BLENDFUNCTION
//! { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA }`. That gives real per-pixel alpha (no GDI color key),
//! so antialiased edges, soft shadows and translucent glows blend correctly over any desktop.
#![cfg(windows)]

use crate::cursor_raster::Frame;
use std::ffi::c_void;
use windows::Win32::Foundation::{COLORREF, HANDLE, HWND, POINT, SIZE};
use windows::Win32::Graphics::Gdi::{
    CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GdiFlush, GetDC, ReleaseDC, SelectObject, BITMAPINFO,
    BITMAPINFOHEADER, BLENDFUNCTION, AC_SRC_ALPHA, AC_SRC_OVER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
};
use windows::Win32::UI::WindowsAndMessaging::{UpdateLayeredWindow, ULW_ALPHA};

/// A layered window's premultiplied-alpha pixel surface. Owned by the overlay thread (or the
/// short-lived fallback ripple thread); must be dropped before its window is destroyed.
pub struct LayeredSurface {
    hwnd: HWND,
    hdc: HDC,
    bitmap: HBITMAP,
    old_bitmap: HGDIOBJ,
    bits: *mut u8,
    width: i32,
    height: i32,
}

impl LayeredSurface {
    /// Create a `width × height` 32bpp top-down DIB section bound to the layered window `hwnd`.
    pub unsafe fn new(hwnd: HWND, width: i32, height: i32) -> Result<Self, String> {
        if width <= 0 || height <= 0 {
            return Err(format!("invalid layered surface size {}x{}", width, height));
        }
        let screen_dc = GetDC(HWND::default());
        if screen_dc.0.is_null() {
            return Err("GetDC failed".into());
        }
        let mem_dc = CreateCompatibleDC(screen_dc);
        if mem_dc.0.is_null() {
            ReleaseDC(HWND::default(), screen_dc);
            return Err("CreateCompatibleDC failed".into());
        }
        let mut bmi = BITMAPINFO::default();
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width,
            // Negative height = top-down DIB (row 0 is the top row, matching `Frame::pixels`).
            biHeight: -height,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        };
        let mut bits: *mut c_void = std::ptr::null_mut();
        let bitmap = match CreateDIBSection(screen_dc, &bmi, DIB_RGB_COLORS, &mut bits, HANDLE::default(), 0) {
            Ok(bitmap) => bitmap,
            Err(e) => {
                let _ = DeleteDC(mem_dc);
                ReleaseDC(HWND::default(), screen_dc);
                return Err(format!("CreateDIBSection failed: {}", e));
            }
        };
        ReleaseDC(HWND::default(), screen_dc);
        if bits.is_null() {
            let _ = DeleteObject(HGDIOBJ(bitmap.0));
            let _ = DeleteDC(mem_dc);
            return Err("CreateDIBSection returned a null pixel pointer".into());
        }
        let old_bitmap = SelectObject(mem_dc, HGDIOBJ(bitmap.0));
        Ok(Self { hwnd, hdc: mem_dc, bitmap, old_bitmap, bits: bits as *mut u8, width, height })
    }

    /// Copy `frame` (premultiplied RGBA) into the DIB (BGRA) and blend it onto the layered window
    /// at screen position `origin` (top-left of the frame). Moves and sizes the window when needed.
    pub unsafe fn present(&mut self, frame: &Frame, origin: (i32, i32)) -> Result<(), String> {
        if frame.width as i32 != self.width || frame.height as i32 != self.height {
            return Err(format!(
                "frame size {}x{} does not match layered surface {}x{}",
                frame.width, frame.height, self.width, self.height
            ));
        }
        let bgra = frame.to_bgra();
        debug_assert_eq!(bgra.len(), (self.width * self.height * 4) as usize);
        std::ptr::copy_nonoverlapping(bgra.as_ptr(), self.bits, bgra.len());
        let _ = GdiFlush();
        let dst = POINT { x: origin.0, y: origin.1 };
        let size = SIZE { cx: self.width, cy: self.height };
        let src = POINT { x: 0, y: 0 };
        let blend = BLENDFUNCTION {
            BlendOp: AC_SRC_OVER as u8,
            BlendFlags: 0,
            SourceConstantAlpha: 255,
            AlphaFormat: AC_SRC_ALPHA as u8,
        };
        UpdateLayeredWindow(
            self.hwnd,
            HDC::default(),
            Some(&dst),
            Some(&size),
            self.hdc,
            Some(&src),
            COLORREF(0),
            Some(&blend),
            ULW_ALPHA,
        )
        .map_err(|e| format!("UpdateLayeredWindow failed: {}", e))
    }
}

impl Drop for LayeredSurface {
    fn drop(&mut self) {
        unsafe {
            let _ = SelectObject(self.hdc, self.old_bitmap);
            let _ = DeleteObject(HGDIOBJ(self.bitmap.0));
            let _ = DeleteDC(self.hdc);
        }
    }
}
