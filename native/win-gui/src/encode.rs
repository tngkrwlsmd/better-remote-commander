//! WIC JPEG/PNG encoding of a packed BGR24 frame (Windows only; pure helpers are host-tested).
use crate::protocol::HelperError;

/// Convert a packed BGRA buffer (alpha ignored, normalized to opaque) into packed 24-bit BGR rows.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn bgra_to_bgr24(bgra: &[u8], width: u32, height: u32) -> Vec<u8> {
    let pixels = (width as usize).saturating_mul(height as usize);
    let mut out = vec![0u8; pixels * 3];
    let available = bgra.len() / 4;
    let count = pixels.min(available);
    for i in 0..count {
        let s = i * 4;
        let d = i * 3;
        out[d] = bgra[s];
        out[d + 1] = bgra[s + 1];
        out[d + 2] = bgra[s + 2];
    }
    out
}

#[cfg(windows)]
pub fn encode_bgr24(bgr: &[u8], width: u32, height: u32, format: &str, quality: u8) -> Result<Vec<u8>, HelperError> {
    use windows::core::{PWSTR, VARIANT};
    use windows::Win32::Graphics::Imaging::{
        IWICBitmapEncoder, IWICBitmapFrameEncode, IWICImagingFactory, IWICStream, CLSID_WICImagingFactory,
        GUID_ContainerFormatJpeg, GUID_ContainerFormatPng, GUID_WICPixelFormat24bppBGR, WICBitmapEncoderNoCache,
    };
    use windows::Win32::System::Com::StructuredStorage::{IPropertyBag2, PROPBAG2};
    use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
    use windows::Win32::System::Variant::VT_R4;

    let expected = (width as usize) * (height as usize) * 3;
    if expected == 0 || bgr.len() < expected {
        return Err(HelperError::new("GUI_CAPTURE_FAILED", "frame buffer is smaller than the requested image size"));
    }
    let is_png = format == "png";
    // WIC writes the encoded stream into this caller-owned memory buffer.
    let capacity = expected.saturating_add(1 << 20).min(64 << 20);
    let mut buffer = vec![0u8; capacity];
    unsafe {
        let factory: IWICImagingFactory = CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("WIC factory unavailable: {}", e)))?;
        let stream: IWICStream = factory
            .CreateStream()
            .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("WIC stream unavailable: {}", e)))?;
        stream
            .InitializeFromMemory(&buffer[..])
            .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("WIC stream init failed: {}", e)))?;
        let container = if is_png { &GUID_ContainerFormatPng } else { &GUID_ContainerFormatJpeg };
        let encoder: IWICBitmapEncoder = factory
            .CreateEncoder(container, std::ptr::null())
            .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("WIC encoder unavailable: {}", e)))?;
        encoder
            .Initialize(&stream, WICBitmapEncoderNoCache)
            .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("WIC encoder init failed: {}", e)))?;
        let mut frame_opt: Option<IWICBitmapFrameEncode> = None;
        let mut props_opt: Option<IPropertyBag2> = None;
        encoder
            .CreateNewFrame(&mut frame_opt, &mut props_opt)
            .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("WIC frame unavailable: {}", e)))?;
        let frame = frame_opt
            .ok_or_else(|| HelperError::new("GUI_CAPTURE_FAILED", "WIC returned no frame encoder"))?;
        if !is_png {
            if let Some(bag) = props_opt.as_ref() {
                let mut name: Vec<u16> = "ImageQuality".encode_utf16().chain(std::iter::once(0)).collect();
                let mut prop = PROPBAG2::default();
                prop.pstrName = PWSTR(name.as_mut_ptr());
                prop.vt = VT_R4;
                let value = VARIANT::from((quality.clamp(1, 100) as f32) / 100.0);
                let _ = bag.Write(1, &prop, &value);
            }
        }
        let init_result = match props_opt.as_ref() {
            Some(bag) => frame.Initialize(bag),
            None => frame.Initialize(None::<&IPropertyBag2>),
        };
        init_result.map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("WIC frame init failed: {}", e)))?;
        frame
            .SetSize(width, height)
            .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("WIC SetSize failed: {}", e)))?;
        let mut pixel_format = GUID_WICPixelFormat24bppBGR;
        frame
            .SetPixelFormat(&mut pixel_format)
            .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("WIC SetPixelFormat failed: {}", e)))?;
        frame
            .WritePixels(height, width * 3, &bgr[..expected])
            .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("WIC WritePixels failed: {}", e)))?;
        frame
            .Commit()
            .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("WIC frame commit failed: {}", e)))?;
        encoder
            .Commit()
            .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("WIC encoder commit failed: {}", e)))?;
        let mut written: u64 = 0;
        stream
            .Seek(0, windows::Win32::System::Com::STREAM_SEEK_CUR, Some(&mut written))
            .map_err(|e| HelperError::new("GUI_CAPTURE_FAILED", format!("WIC stream position failed: {}", e)))?;
        let size = (written as usize).min(buffer.len());
        if size == 0 {
            return Err(HelperError::new("GUI_CAPTURE_FAILED", "WIC produced an empty image"));
        }
        buffer.truncate(size);
        Ok(buffer)
    }
}

#[cfg(not(windows))]
pub fn encode_bgr24(_bgr: &[u8], _width: u32, _height: u32, _format: &str, _quality: u8) -> Result<Vec<u8>, HelperError> {
    Err(HelperError::new("GUI_UNSUPPORTED", "image encoding requires the Windows helper"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_packed_bgra_to_bgr24() {
        let src = [1u8, 2, 3, 255, 10, 20, 30, 0];
        let out = bgra_to_bgr24(&src, 2, 1);
        assert_eq!(out, vec![1, 2, 3, 10, 20, 30]);
    }
}
