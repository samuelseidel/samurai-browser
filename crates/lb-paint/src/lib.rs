//! CPU rasterizer for HTML Canvas 2D (`tiny-skia` + `png`) with deterministic
//! per-persona `Sfc32` readback noise (ADR 0004).
//!
//! Allocated lazily only when a page calls `canvas.getContext("2d")`.

pub mod wireframe;

use std::f32::consts::PI;

use lb_persona::sfc32::Sfc32;
use tiny_skia::{
    Color, FillRule, LineCap, LineJoin, Paint, PathBuilder, Pixmap, Rect, Stroke, Transform,
};

/// Saved Canvas 2D drawing state stack entry.
#[derive(Debug, Clone)]
struct SavedState {
    fill_color: Color,
    stroke_color: Color,
    line_width: f32,
    global_alpha: f32,
    font_size_px: f32,
    transform: Transform,
}

/// CPU-backed 2D rendering context for a single `<canvas>` element.
pub struct Canvas2D {
    pixmap: Pixmap,
    path: PathBuilder,
    fill_color: Color,
    stroke_color: Color,
    line_width: f32,
    global_alpha: f32,
    font_size_px: f32,
    transform: Transform,
    stack: Vec<SavedState>,
    has_drawn: bool,
}

impl Canvas2D {
    /// Allocate a transparent RGBA8888 canvas surface clamped to safe bounds.
    pub fn new(width: u32, height: u32) -> Self {
        let w = width.clamp(1, 4096);
        let h = height.clamp(1, 4096);
        let pixmap = Pixmap::new(w, h).expect("clamped canvas dimensions are valid");
        Self {
            pixmap,
            path: PathBuilder::new(),
            fill_color: Color::BLACK,
            stroke_color: Color::BLACK,
            line_width: 1.0,
            global_alpha: 1.0,
            font_size_px: 10.0,
            transform: Transform::identity(),
            stack: Vec::new(),
            has_drawn: false,
        }
    }

    pub fn width(&self) -> u32 {
        self.pixmap.width()
    }

    pub fn height(&self) -> u32 {
        self.pixmap.height()
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        let w = width.clamp(1, 4096);
        let h = height.clamp(1, 4096);
        if w != self.width() || h != self.height() {
            self.pixmap = Pixmap::new(w, h).expect("clamped canvas dimensions are valid");
            self.path = PathBuilder::new();
            self.transform = Transform::identity();
            self.stack.clear();
            self.has_drawn = false;
        }
    }

    pub fn set_fill_style(&mut self, css: &str) {
        if let Some(c) = parse_css_color(css) {
            self.fill_color = c;
        }
    }

    pub fn set_stroke_style(&mut self, css: &str) {
        if let Some(c) = parse_css_color(css) {
            self.stroke_color = c;
        }
    }

    pub fn set_line_width(&mut self, w: f32) {
        if w.is_finite() && w > 0.0 {
            self.line_width = w;
        }
    }

    pub fn set_global_alpha(&mut self, a: f32) {
        if a.is_finite() && (0.0..=1.0).contains(&a) {
            self.global_alpha = a;
        }
    }

    pub fn set_font(&mut self, font: &str) {
        // Extract pixel size (e.g. "14px Arial" -> 14.0; "11pt Georgia" -> 14.67).
        for tok in font.split_whitespace() {
            let lower = tok.to_ascii_lowercase();
            if let Some(px) = lower.strip_suffix("px")
                && let Ok(v) = px.parse::<f32>()
                && v > 0.0
            {
                self.font_size_px = v.clamp(1.0, 256.0);
                return;
            }
            if let Some(pt) = lower.strip_suffix("pt")
                && let Ok(v) = pt.parse::<f32>()
                && v > 0.0
            {
                self.font_size_px = (v * 96.0 / 72.0).clamp(1.0, 256.0);
                return;
            }
        }
    }

    pub fn save(&mut self) {
        self.stack.push(SavedState {
            fill_color: self.fill_color,
            stroke_color: self.stroke_color,
            line_width: self.line_width,
            global_alpha: self.global_alpha,
            font_size_px: self.font_size_px,
            transform: self.transform,
        });
    }

    pub fn restore(&mut self) {
        if let Some(s) = self.stack.pop() {
            self.fill_color = s.fill_color;
            self.stroke_color = s.stroke_color;
            self.line_width = s.line_width;
            self.global_alpha = s.global_alpha;
            self.font_size_px = s.font_size_px;
            self.transform = s.transform;
        }
    }

    pub fn translate(&mut self, x: f32, y: f32) {
        self.transform = self.transform.pre_translate(x, y);
    }

    pub fn scale(&mut self, sx: f32, sy: f32) {
        self.transform = self.transform.pre_scale(sx, sy);
    }

    pub fn rotate(&mut self, radians: f32) {
        self.transform = self.transform.pre_rotate(radians.to_degrees());
    }

    pub fn set_transform(&mut self, a: f32, b: f32, c: f32, d: f32, e: f32, f: f32) {
        self.transform = Transform::from_row(a, b, c, d, e, f);
    }

    pub fn reset_transform(&mut self) {
        self.transform = Transform::identity();
    }

    fn make_paint(&self, color: Color) -> Paint<'static> {
        let mut paint = Paint::default();
        paint.set_color(
            Color::from_rgba(
                color.red(),
                color.green(),
                color.blue(),
                (color.alpha() * self.global_alpha).clamp(0.0, 1.0),
            )
            .unwrap_or(color),
        );
        paint.anti_alias = true;
        paint
    }

    pub fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32) {
        let Some(rect) = Rect::from_xywh(x, y, w, h) else {
            return;
        };
        let paint = self.make_paint(self.fill_color);
        self.pixmap.fill_rect(rect, &paint, self.transform, None);
        self.has_drawn = true;
    }

    pub fn stroke_rect(&mut self, x: f32, y: f32, w: f32, h: f32) {
        let Some(rect) = Rect::from_xywh(x, y, w, h) else {
            return;
        };
        let mut pb = PathBuilder::new();
        pb.push_rect(rect);
        if let Some(path) = pb.finish() {
            let paint = self.make_paint(self.stroke_color);
            let stroke = Stroke {
                width: self.line_width,
                ..Stroke::default()
            };
            self.pixmap
                .stroke_path(&path, &paint, &stroke, self.transform, None);
            self.has_drawn = true;
        }
    }

    pub fn clear_rect(&mut self, x: f32, y: f32, w: f32, h: f32) {
        let Some(rect) = Rect::from_xywh(x, y, w, h) else {
            return;
        };
        let mut paint = Paint::default();
        paint.set_color(Color::TRANSPARENT);
        paint.blend_mode = tiny_skia::BlendMode::Source;
        self.pixmap.fill_rect(rect, &paint, self.transform, None);
    }

    pub fn begin_path(&mut self) {
        self.path = PathBuilder::new();
    }

    pub fn move_to(&mut self, x: f32, y: f32) {
        self.path.move_to(x, y);
    }

    pub fn line_to(&mut self, x: f32, y: f32) {
        self.path.line_to(x, y);
    }

    pub fn quad_to(&mut self, cx: f32, cy: f32, x: f32, y: f32) {
        self.path.quad_to(cx, cy, x, y);
    }

    pub fn cubic_to(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, x: f32, y: f32) {
        self.path.cubic_to(x1, y1, x2, y2, x, y);
    }

    pub fn rect(&mut self, x: f32, y: f32, w: f32, h: f32) {
        if let Some(r) = Rect::from_xywh(x, y, w, h) {
            self.path.push_rect(r);
        }
    }

    pub fn arc(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        start_angle: f32,
        end_angle: f32,
        ccw: bool,
    ) {
        if radius <= 0.0 || !radius.is_finite() {
            return;
        }
        let mut sweep = end_angle - start_angle;
        if ccw {
            if sweep >= 0.0 {
                sweep = (sweep % (2.0 * PI)) - 2.0 * PI;
            }
        } else if sweep <= 0.0 {
            sweep = (sweep % (2.0 * PI)) + 2.0 * PI;
        }
        if sweep.abs() > 2.0 * PI {
            sweep = if ccw { -2.0 * PI } else { 2.0 * PI };
        }
        let steps = ((sweep.abs() / (PI / 16.0)).ceil() as usize).clamp(4, 64);
        for i in 0..=steps {
            let t = i as f32 / steps as f32;
            let angle = start_angle + sweep * t;
            let x = cx + radius * angle.cos();
            let y = cy + radius * angle.sin();
            if i == 0 && self.path.is_empty() {
                self.path.move_to(x, y);
            } else {
                self.path.line_to(x, y);
            }
        }
    }

    pub fn close_path(&mut self) {
        self.path.close();
    }

    pub fn fill(&mut self) {
        if let Some(path) = self.path.clone().finish() {
            let paint = self.make_paint(self.fill_color);
            self.pixmap
                .fill_path(&path, &paint, FillRule::Winding, self.transform, None);
            self.has_drawn = true;
        }
    }

    pub fn stroke(&mut self) {
        if let Some(path) = self.path.clone().finish() {
            let paint = self.make_paint(self.stroke_color);
            let stroke = Stroke {
                width: self.line_width,
                line_cap: LineCap::Butt,
                line_join: LineJoin::Miter,
                ..Stroke::default()
            };
            self.pixmap
                .stroke_path(&path, &paint, &stroke, self.transform, None);
            self.has_drawn = true;
        }
    }

    /// Deterministic vector stroke glyph rasterizer for `fillText`/`strokeText`
    /// so text draws real anti-aliased pixels even on minimal containers without
    /// system `.ttf` files.
    pub fn draw_text(&mut self, text: &str, x: f32, y: f32, is_stroke: bool) {
        let sz = self.font_size_px;
        let advance = sz * 0.58;
        let top = y - sz * 0.8;
        let mut cursor_x = x;
        let color = if is_stroke {
            self.stroke_color
        } else {
            self.fill_color
        };
        let paint = self.make_paint(color);
        let stroke = Stroke {
            width: (sz * 0.1).max(1.0),
            line_cap: LineCap::Round,
            line_join: LineJoin::Round,
            ..Stroke::default()
        };

        for ch in text.chars() {
            if !ch.is_whitespace() {
                let mut pb = PathBuilder::new();
                // Derive deterministic geometric glyph strokes from the Unicode code point
                // so distinct strings produce distinct anti-aliased pixel patterns.
                let code = ch as u32;
                let w = advance * 0.72;
                let h = sz * 0.72;
                let x0 = cursor_x + advance * 0.12;
                let y0 = top + sz * 0.08;
                let x1 = x0 + w;
                let y1 = y0 + h;
                let xm = (x0 + x1) * 0.5;
                let ym = (y0 + y1) * 0.5;

                // Outer frame/stem strokes driven by bit pattern of `code`.
                if (code & 1) != 0 {
                    pb.move_to(x0, y0);
                    pb.line_to(x0, y1);
                }
                if (code & 2) != 0 {
                    pb.move_to(x1, y0);
                    pb.line_to(x1, y1);
                }
                if (code & 4) != 0 {
                    pb.move_to(x0, y0);
                    pb.line_to(x1, y0);
                }
                if (code & 8) != 0 {
                    pb.move_to(x0, ym);
                    pb.line_to(x1, ym);
                }
                if (code & 16) != 0 {
                    pb.move_to(x0, y1);
                    pb.line_to(x1, y1);
                }
                if (code & 32) != 0 {
                    pb.move_to(x0, y0);
                    pb.quad_to(x1, ym, x0, y1);
                } else {
                    pb.move_to(xm, y0);
                    pb.line_to(xm, y1);
                }
                if let Some(path) = pb.finish() {
                    self.pixmap
                        .stroke_path(&path, &paint, &stroke, self.transform, None);
                }
            }
            cursor_x += advance;
        }
        self.has_drawn = true;
    }

    pub fn measure_text_width(&self, text: &str) -> f64 {
        text.chars().count() as f64 * f64::from(self.font_size_px) * 0.58
    }

    /// Return unpremultiplied RGBA8888 pixels with bounded deterministic ±1 LSB
    /// `Sfc32` noise applied on non-transparent pixels.
    pub fn read_rgba(&self, seed: [u8; 16]) -> Vec<u8> {
        let mut rgba = Vec::with_capacity((self.width() * self.height() * 4) as usize);
        for px in self.pixmap.pixels() {
            let c = px.demultiply();
            rgba.push(c.red());
            rgba.push(c.green());
            rgba.push(c.blue());
            rgba.push(c.alpha());
        }
        if self.has_drawn {
            apply_seeded_lsb_noise(&mut rgba, seed, self.width(), self.height());
        }
        rgba
    }

    /// Read a sub-rectangle of RGBA8888 pixels (`ctx.getImageData(sx, sy, sw, sh)`).
    pub fn get_image_data(&self, sx: i32, sy: i32, sw: u32, sh: u32, seed: [u8; 16]) -> Vec<u8> {
        let full = self.read_rgba(seed);
        let cw = self.width() as i32;
        let ch = self.height() as i32;
        let mut out = vec![0u8; (sw as usize) * (sh as usize) * 4];
        for row in 0..sh as i32 {
            let y = sy + row;
            if y < 0 || y >= ch {
                continue;
            }
            for col in 0..sw as i32 {
                let x = sx + col;
                if x < 0 || x >= cw {
                    continue;
                }
                let src = ((y * cw + x) * 4) as usize;
                let dst = ((row as usize) * (sw as usize) + (col as usize)) * 4;
                out[dst..dst + 4].copy_from_slice(&full[src..src + 4]);
            }
        }
        out
    }

    /// Encode the canvas to PNG bytes (with deterministic seeded readback noise).
    pub fn to_png_bytes(&self, seed: [u8; 16]) -> Result<Vec<u8>, String> {
        let rgba = self.read_rgba(seed);
        let mut buf = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut buf, self.width(), self.height());
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder
                .write_header()
                .map_err(|e| format!("png header: {e}"))?;
            writer
                .write_image_data(&rgba)
                .map_err(|e| format!("png encode: {e}"))?;
        }
        Ok(buf)
    }
}

/// Mix dimensions into the persona's 16-byte seed and perturb RGB channels by
/// deterministic ±1 on drawn pixels. Same seed + same drawing ⇒ bit-identical
/// output; different seed ⇒ distinct output.
fn apply_seeded_lsb_noise(rgba: &mut [u8], mut seed: [u8; 16], w: u32, h: u32) {
    let wb = w.to_be_bytes();
    let hb = h.to_be_bytes();
    for i in 0..4 {
        seed[i] ^= wb[i];
        seed[i + 4] ^= hb[i];
    }
    let mut rng = Sfc32::new(seed);
    for px in rgba.as_chunks_mut::<4>().0 {
        if px[3] > 0 {
            for ch in &mut px[0..3] {
                let delta = rng.noise(1);
                *ch = (*ch as i32 + delta).clamp(0, 255) as u8;
            }
        }
    }
}

/// Parse common CSS colors (`#rgb`, `#rrggbb`, `#rrggbbaa`, `rgb(...)`, `rgba(...)`,
/// and standard CSS named colors).
pub fn parse_css_color(input: &str) -> Option<Color> {
    let s = input.trim().to_ascii_lowercase();
    if let Some(hex) = s.strip_prefix('#') {
        return match hex.len() {
            3 => {
                let r = u8::from_str_radix(&hex[0..1], 16).ok()? * 17;
                let g = u8::from_str_radix(&hex[1..2], 16).ok()? * 17;
                let b = u8::from_str_radix(&hex[2..3], 16).ok()? * 17;
                Some(Color::from_rgba8(r, g, b, 255))
            }
            6 => {
                let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
                let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
                let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
                Some(Color::from_rgba8(r, g, b, 255))
            }
            8 => {
                let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
                let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
                let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
                let a = u8::from_str_radix(&hex[6..8], 16).ok()?;
                Some(Color::from_rgba8(r, g, b, a))
            }
            _ => None,
        };
    }
    if let Some(inner) = s
        .strip_prefix("rgba(")
        .or_else(|| s.strip_prefix("rgb("))
        .and_then(|t| t.strip_suffix(')'))
    {
        let parts: Vec<&str> = inner
            .split(|c: char| c == ',' || c == '/' || c.is_ascii_whitespace())
            .filter(|t| !t.is_empty())
            .collect();
        if parts.len() >= 3 {
            let r = parts[0].parse::<f32>().ok()?.clamp(0.0, 255.0) as u8;
            let g = parts[1].parse::<f32>().ok()?.clamp(0.0, 255.0) as u8;
            let b = parts[2].parse::<f32>().ok()?.clamp(0.0, 255.0) as u8;
            let a = if parts.len() >= 4 {
                (parts[3].parse::<f32>().ok()?.clamp(0.0, 1.0) * 255.0).round() as u8
            } else {
                255
            };
            return Some(Color::from_rgba8(r, g, b, a));
        }
    }
    match s.as_str() {
        "black" => Some(Color::from_rgba8(0, 0, 0, 255)),
        "white" => Some(Color::from_rgba8(255, 255, 255, 255)),
        "red" => Some(Color::from_rgba8(255, 0, 0, 255)),
        "green" => Some(Color::from_rgba8(0, 128, 0, 255)),
        "blue" => Some(Color::from_rgba8(0, 0, 255, 255)),
        "yellow" => Some(Color::from_rgba8(255, 255, 0, 255)),
        "cyan" | "aqua" => Some(Color::from_rgba8(0, 255, 255, 255)),
        "magenta" | "fuchsia" => Some(Color::from_rgba8(255, 0, 255, 255)),
        "orange" => Some(Color::from_rgba8(255, 165, 0, 255)),
        "purple" => Some(Color::from_rgba8(128, 0, 128, 255)),
        "gray" | "grey" => Some(Color::from_rgba8(128, 128, 128, 255)),
        "transparent" => Some(Color::TRANSPARENT),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canvas_is_deterministic_per_seed_and_distinct_across_seeds() {
        let mut c = Canvas2D::new(200, 50);
        c.set_fill_style("#f60");
        c.fill_rect(10.0, 5.0, 120.0, 30.0);
        c.set_fill_style("rgba(102, 204, 0, 0.7)");
        c.set_font("14px Arial");
        c.draw_text("Samurai Browser", 14.0, 28.0, false);

        let seed_a = [1u8; 16];
        let seed_b = [2u8; 16];
        let png_a1 = c.to_png_bytes(seed_a).unwrap();
        let png_a2 = c.to_png_bytes(seed_a).unwrap();
        let png_b = c.to_png_bytes(seed_b).unwrap();

        assert!(png_a1.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert_eq!(png_a1, png_a2, "same seed must yield bit-identical PNG");
        assert_ne!(png_a1, png_b, "different seeds must yield distinct PNGs");
    }
}
