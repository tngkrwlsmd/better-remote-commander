//! Renders the BRC AI cursor preview sheet with the exact same software pixel generator that
//! `brc-gui-helper` uses for the live overlay (`src/cursor_raster.rs`).
//!
//! Layout: left column dark desktop `#1e2024`, right column white `#ffffff`; top row 4× zoom of
//! the idle cursor and a mid-click ripple (t = 0.25); bottom strips show actual-size renderings at
//! 1.0× / 1.5× / 2.0× DPI scales.
//!
//! Usage: `cargo run --release --example cursor_preview -- downloads/brc-ai-cursor-preview.png`

#![allow(dead_code)]

#[path = "../src/cursor_raster.rs"]
mod cursor_raster;

use cursor_raster::{CursorRasterizer, Frame};

const WIDTH: usize = 1600;
const HEIGHT: usize = 1104;

const DARK_BG: [u8; 3] = [0x1E, 0x20, 0x24];
const WHITE_BG: [u8; 3] = [0xFF, 0xFF, 0xFF];
const HEADER_ON_DARK: [u8; 3] = [0xEE, 0xF2, 0xF6];
const HEADER_ON_WHITE: [u8; 3] = [0x1B, 0x1F, 0x24];
const MUTED_ON_DARK: [u8; 3] = [0x8D, 0x96, 0xA3];
const MUTED_ON_WHITE: [u8; 3] = [0x62, 0x6B, 0x78];
const ACCENT: [u8; 3] = [0x1C, 0x8A, 0x82];
const DIVIDER_ON_DARK: [u8; 3] = [0x33, 0x38, 0x40];
const DIVIDER_ON_WHITE: [u8; 3] = [0xE2, 0xE6, 0xEB];

struct Canvas {
    width: usize,
    height: usize,
    rgb: Vec<u8>,
}

impl Canvas {
    fn new(width: usize, height: usize) -> Self {
        Self { width, height, rgb: vec![0; width * height * 3] }
    }

    fn fill_rect(&mut self, x: i32, y: i32, w: i32, h: i32, color: [u8; 3]) {
        for py in y.max(0)..(y + h).min(self.height as i32) {
            for px in x.max(0)..(x + w).min(self.width as i32) {
                let i = (py as usize * self.width + px as usize) * 3;
                self.rgb[i..i + 3].copy_from_slice(&color);
            }
        }
    }

    /// Composite a premultiplied-alpha frame so its hotspot lands on `(hotspot_x, hotspot_y)`.
    fn blit_frame(&mut self, frame: &Frame, hotspot_x: i32, hotspot_y: i32) {
        let ox = hotspot_x - frame.hotspot.0;
        let oy = hotspot_y - frame.hotspot.1;
        for fy in 0..frame.height {
            for fx in 0..frame.width {
                let [r, g, b, a] = frame.pixel(fx, fy);
                if a == 0 {
                    continue;
                }
                let x = ox + fx as i32;
                let y = oy + fy as i32;
                if x < 0 || y < 0 || x >= self.width as i32 || y >= self.height as i32 {
                    continue;
                }
                let inv = 1.0 - a as f32 / 255.0;
                let i = (y as usize * self.width + x as usize) * 3;
                let src = [r as f32, g as f32, b as f32];
                for c in 0..3 {
                    let dst = self.rgb[i + c] as f32;
                    self.rgb[i + c] = (src[c] + dst * inv).round().clamp(0.0, 255.0) as u8;
                }
            }
        }
    }

    fn draw_text(&mut self, x: i32, y: i32, text: &str, scale: i32, color: [u8; 3]) {
        let mut cursor = x;
        for ch in text.chars() {
            let g = glyph(ch);
            for (row, bits) in g.iter().enumerate() {
                for (col, bit) in bits.chars().enumerate() {
                    if bit == '1' {
                        self.fill_rect(
                            cursor + col as i32 * scale,
                            y + row as i32 * scale,
                            scale,
                            scale,
                            color,
                        );
                    }
                }
            }
            cursor += 6 * scale;
        }
    }

    fn text_width(text: &str, scale: i32) -> i32 {
        let chars = text.chars().count() as i32;
        (chars * 6 - 1) * scale
    }

    fn draw_text_centered(&mut self, center_x: i32, y: i32, text: &str, scale: i32, color: [u8; 3]) {
        let w = Self::text_width(text, scale);
        self.draw_text(center_x - w / 2, y, text, scale, color);
    }
}

fn main() {
    let out_path = std::env::args().nth(1).unwrap_or_else(|| "brc-ai-cursor-preview.png".to_string());
    let mut canvas = Canvas::new(WIDTH, HEIGHT);

    // Backgrounds: left dark desktop #1e2024, right white #ffffff.
    canvas.fill_rect(0, 0, 800, HEIGHT as i32, DARK_BG);
    canvas.fill_rect(800, 0, 800, HEIGHT as i32, WHITE_BG);

    // Column headers + subtitle.
    canvas.draw_text(36, 28, "DARK  #1E2024", 3, HEADER_ON_DARK);
    canvas.draw_text(836, 28, "WHITE  #FFFFFF", 3, HEADER_ON_WHITE);
    canvas.draw_text(36, 74, "BRC AI CURSOR  -  32-BIT PREMULTIPLIED ALPHA", 2, ACCENT);
    canvas.draw_text(836, 74, "BRC AI CURSOR  -  32-BIT PREMULTIPLIED ALPHA", 2, ACCENT);

    // Hero (4× zoom): idle cursor and mid-click ripple on both backgrounds.
    let hero = CursorRasterizer::new(4.0);
    let idle = hero.frame(None);
    let ripple = hero.frame(Some(0.25));
    for (col_x, muted) in [(0, MUTED_ON_DARK), (800, MUTED_ON_WHITE)] {
        canvas.blit_frame(&idle, col_x + 215, 330);
        canvas.blit_frame(&ripple, col_x + 590, 330);
        canvas.draw_text_centered(col_x + 215, 556, "IDLE  -  4X ZOOM", 2, muted);
        canvas.draw_text_centered(col_x + 590, 556, "CLICK RIPPLE  T=0.25  -  4X ZOOM", 2, muted);
    }

    // Divider between the hero and the actual-size strips.
    for x in 0..WIDTH as i32 {
        let color = if x < 800 { DIVIDER_ON_DARK } else { DIVIDER_ON_WHITE };
        canvas.fill_rect(x, 620, 1, 2, color);
    }

    // Actual-size strips: dark (y 622..863) and white (y 863..1104).
    for (strip_top, bg, header_color, muted) in [
        (622, DARK_BG, HEADER_ON_DARK, MUTED_ON_DARK),
        (863, WHITE_BG, HEADER_ON_WHITE, MUTED_ON_WHITE),
    ] {
        canvas.fill_rect(0, strip_top, WIDTH as i32, 242, bg);
        let title = if bg == DARK_BG { "ACTUAL SIZE  -  DARK" } else { "ACTUAL SIZE  -  WHITE" };
        canvas.draw_text(36, strip_top + 16, title, 2, header_color);
        if bg == DARK_BG {
            canvas.draw_text(36, strip_top + 44, "SAME PIXELS AS brc-gui-helper.exe", 2, muted);
        }

        let items: [(i32, f32, Option<f32>, &str); 5] = [
            (390, 1.0, None, "1.0X  IDLE"),
            (590, 1.5, None, "1.5X  IDLE"),
            (850, 2.0, None, "2.0X  IDLE"),
            (1130, 1.5, Some(0.25), "1.5X  RIPPLE"),
            (1420, 2.0, Some(0.30), "2.0X  RIPPLE"),
        ];
        for (hot_x, scale, ripple_t, label) in items {
            let rast = CursorRasterizer::new(scale);
            let frame = rast.frame(ripple_t);
            let hot_y = strip_top + 112;
            canvas.blit_frame(&frame, hot_x, hot_y);
            canvas.draw_text_centered(hot_x, strip_top + 14, label, 2, muted);
        }
    }

    match write_png(&out_path, WIDTH, HEIGHT, &canvas.rgb) {
        Ok(()) => println!("wrote {} ({}x{})", out_path, WIDTH, HEIGHT),
        Err(err) => {
            eprintln!("failed to write {}: {}", out_path, err);
            std::process::exit(1);
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal 5×7 bitmap font (uppercase, digits, a few symbols)
// ---------------------------------------------------------------------------

fn glyph(ch: char) -> [&'static str; 7] {
    let up = ch.to_ascii_uppercase();
    match up {
        'A' => ["01110", "10001", "10001", "11111", "10001", "10001", "10001"],
        'B' => ["11110", "10001", "10001", "11110", "10001", "10001", "11110"],
        'C' => ["01110", "10001", "10000", "10000", "10000", "10001", "01110"],
        'D' => ["11100", "10010", "10001", "10001", "10001", "10010", "11100"],
        'E' => ["11111", "10000", "10000", "11110", "10000", "10000", "11111"],
        'F' => ["11111", "10000", "10000", "11110", "10000", "10000", "10000"],
        'G' => ["01110", "10001", "10000", "10111", "10001", "10001", "01111"],
        'H' => ["10001", "10001", "10001", "11111", "10001", "10001", "10001"],
        'I' => ["01110", "00100", "00100", "00100", "00100", "00100", "01110"],
        'J' => ["00111", "00010", "00010", "00010", "00010", "10010", "01100"],
        'K' => ["10001", "10010", "10100", "11000", "10100", "10010", "10001"],
        'L' => ["10000", "10000", "10000", "10000", "10000", "10000", "11111"],
        'M' => ["10001", "11011", "10101", "10101", "10001", "10001", "10001"],
        'N' => ["10001", "11001", "10101", "10011", "10001", "10001", "10001"],
        'O' => ["01110", "10001", "10001", "10001", "10001", "10001", "01110"],
        'P' => ["11110", "10001", "10001", "11110", "10000", "10000", "10000"],
        'Q' => ["01110", "10001", "10001", "10001", "10101", "10010", "01101"],
        'R' => ["11110", "10001", "10001", "11110", "10100", "10010", "10001"],
        'S' => ["01111", "10000", "10000", "01110", "00001", "00001", "11110"],
        'T' => ["11111", "00100", "00100", "00100", "00100", "00100", "00100"],
        'U' => ["10001", "10001", "10001", "10001", "10001", "10001", "01110"],
        'V' => ["10001", "10001", "10001", "10001", "10001", "01010", "00100"],
        'W' => ["10001", "10001", "10001", "10101", "10101", "11011", "10001"],
        'X' => ["10001", "10001", "01010", "00100", "01010", "10001", "10001"],
        'Y' => ["10001", "10001", "01010", "00100", "00100", "00100", "00100"],
        'Z' => ["11111", "00001", "00010", "00100", "01000", "10000", "11111"],
        '0' => ["01110", "10001", "10011", "10101", "11001", "10001", "01110"],
        '1' => ["00100", "01100", "00100", "00100", "00100", "00100", "01110"],
        '2' => ["01110", "10001", "00001", "00010", "00100", "01000", "11111"],
        '3' => ["11111", "00010", "00100", "00010", "00001", "10001", "01110"],
        '4' => ["00010", "00110", "01010", "10010", "11111", "00010", "00010"],
        '5' => ["11111", "10000", "11110", "00001", "00001", "10001", "01110"],
        '6' => ["00110", "01000", "10000", "11110", "10001", "10001", "01110"],
        '7' => ["11111", "00001", "00010", "00100", "01000", "01000", "01000"],
        '8' => ["01110", "10001", "10001", "01110", "10001", "10001", "01110"],
        '9' => ["01110", "10001", "10001", "01111", "00001", "00010", "01100"],
        '#' => ["01010", "01010", "11111", "01010", "11111", "01010", "01010"],
        '.' => ["00000", "00000", "00000", "00000", "00000", "01100", "01100"],
        ':' => ["00000", "01100", "01100", "00000", "01100", "01100", "00000"],
        '=' => ["00000", "00000", "11111", "00000", "11111", "00000", "00000"],
        '-' => ["00000", "00000", "00000", "11111", "00000", "00000", "00000"],
        '/' => ["00001", "00010", "00010", "00100", "01000", "01000", "10000"],
        '+' => ["00000", "00100", "00100", "11111", "00100", "00100", "00000"],
        '(' => ["00010", "00100", "01000", "01000", "01000", "00100", "00010"],
        ')' => ["01000", "00100", "00010", "00010", "00010", "00100", "01000"],
        _ => ["00000", "00000", "00000", "00000", "00000", "00000", "00000"],
    }
}

// ---------------------------------------------------------------------------
// Minimal PNG writer (truecolour RGB, filter 0, zlib stored blocks)
// ---------------------------------------------------------------------------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn write_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn write_png(path: &str, width: usize, height: usize, rgb: &[u8]) -> std::io::Result<()> {
    assert_eq!(rgb.len(), width * height * 3);
    let mut raw = Vec::with_capacity((width * 3 + 1) * height);
    for y in 0..height {
        raw.push(0); // filter type 0 (None)
        raw.extend_from_slice(&rgb[y * width * 3..(y + 1) * width * 3]);
    }
    // zlib stream with stored (uncompressed) deflate blocks.
    let mut z = vec![0x78u8, 0x01];
    let chunks: Vec<&[u8]> = raw.chunks(65_535).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        let last = i + 1 == chunks.len();
        z.push(if last { 1 } else { 0 });
        let len = chunk.len() as u16;
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&(!len).to_le_bytes());
        z.extend_from_slice(chunk);
    }
    z.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&(width as u32).to_be_bytes());
    ihdr.extend_from_slice(&(height as u32).to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit, truecolour RGB, no interlace
    write_chunk(&mut png, b"IHDR", &ihdr);
    write_chunk(&mut png, b"IDAT", &z);
    write_chunk(&mut png, b"IEND", &[]);
    std::fs::write(path, png)
}
