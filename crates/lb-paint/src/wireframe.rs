//! Lightweight wireframe & Set-of-Marks (SoM) PNG renderer for multimodal AI
//! agents and CDP `Page.captureScreenshot`.
//!
//! Renders `taffy` layout boxes, legible ASCII labels (via an embedded 5x7
//! bitmap font, requiring zero system `.ttf` files), and high-contrast
//! `@e1..@eN` Set-of-Marks badges onto a `tiny-skia` `Pixmap` and encodes PNG.

use lb_ax::{AxElement, AxSnapshot};
use lb_dom::{Document, NodeId};
use lb_layout::LayoutEngine;
use lb_persona::Persona;
use tiny_skia::{Color, Paint, PathBuilder, Pixmap, Rect, Stroke, Transform};

/// Configuration for [`render_wireframe_png`].
#[derive(Debug, Clone)]
pub struct WireframeOptions {
    pub width: u32,
    pub height: u32,
    /// Overlay high-contrast `@e1..@eN` Set-of-Marks badges on interactive elements.
    pub set_of_marks: bool,
}

impl Default for WireframeOptions {
    fn default() -> Self {
        Self {
            width: 1280,
            height: 800,
            set_of_marks: true,
        }
    }
}

/// Render a clean wireframe + optional Set-of-Marks PNG of `doc` + `snapshot`.
pub fn render_wireframe_png(
    doc: &Document,
    persona: &Persona,
    layout: &mut LayoutEngine,
    snapshot: &AxSnapshot,
    opts: &WireframeOptions,
) -> Result<Vec<u8>, String> {
    let w = opts.width.clamp(320, 1920);
    let h = opts.height.clamp(240, 1440);
    let mut pixmap = Pixmap::new(w, h).ok_or_else(|| "invalid wireframe dimensions".to_owned())?;

    // Background: crisp light slate (#f8fafc)
    fill_solid(
        &mut pixmap,
        0.0,
        0.0,
        w as f32,
        h as f32,
        rgba(248, 250, 252, 255),
    );

    // Top browser bar (height 32px) with title + URL
    const BAR_H: f32 = 32.0;
    fill_solid(
        &mut pixmap,
        0.0,
        0.0,
        w as f32,
        BAR_H,
        rgba(15, 23, 42, 255),
    );
    let header_text = if snapshot.title.is_empty() {
        snapshot.url.clone()
    } else {
        format!("{}  |  {}", snapshot.title, snapshot.url)
    };
    draw_bitmap_text(
        &mut pixmap,
        &header_text,
        10,
        10,
        2,
        rgba(241, 245, 249, 255),
        w.saturating_sub(20),
    );

    // Draw structural layout boxes (headings, sections, paragraphs) from `taffy`
    if let Some(root) = doc.body().or_else(|| doc.document_element()) {
        draw_dom_boxes(&mut pixmap, doc, persona, layout, root, BAR_H, w, h);
    }

    // Draw interactive elements & Set-of-Marks `@eN` overlays
    let mut cursor_y = BAR_H + 14.0;
    for el in &snapshot.elements {
        let (x, y, bw, bh) = resolved_box(el, BAR_H, &mut cursor_y, w);
        if y > h as f32 {
            continue;
        }
        let (fill_c, stroke_c, text_c) = match el.role.as_str() {
            "button" => (
                rgba(30, 41, 59, 255),
                rgba(15, 23, 42, 255),
                rgba(255, 255, 255, 255),
            ),
            "textbox" | "searchbox" | "combobox" => (
                rgba(255, 255, 255, 255),
                rgba(37, 99, 235, 255),
                rgba(15, 23, 42, 255),
            ),
            "link" => (
                rgba(239, 246, 255, 255),
                rgba(59, 130, 246, 255),
                rgba(29, 78, 216, 255),
            ),
            _ => (
                rgba(255, 255, 255, 255),
                rgba(148, 163, 184, 255),
                rgba(30, 41, 59, 255),
            ),
        };
        fill_solid(&mut pixmap, x, y, bw, bh, fill_c);
        stroke_rect(&mut pixmap, x, y, bw, bh, 1.5, stroke_c);

        let label = if let Some(val) = &el.value
            && !val.is_empty()
        {
            format!("{}: {}", el.name, val)
        } else if el.name.is_empty() {
            el.role.clone()
        } else {
            el.name.clone()
        };
        draw_bitmap_text(
            &mut pixmap,
            &label,
            (x as i32) + 8,
            (y as i32) + 7,
            1,
            text_c,
            (bw as u32).saturating_sub(14),
        );

        if opts.set_of_marks {
            let badge_w = ((el.ref_id.len() as f32) * 6.0 + 8.0).max(26.0);
            let badge_h = 13.0;
            let bx = x.max(2.0);
            let by = (y - badge_h + 2.0).max(BAR_H + 2.0);
            fill_solid(
                &mut pixmap,
                bx,
                by,
                badge_w,
                badge_h,
                rgba(225, 29, 72, 255),
            );
            draw_bitmap_text(
                &mut pixmap,
                &el.ref_id,
                (bx as i32) + 4,
                (by as i32) + 3,
                1,
                rgba(255, 255, 255, 255),
                badge_w as u32,
            );
        }
    }

    encode_pixmap_png(&pixmap)
}

fn resolved_box(
    el: &AxElement,
    bar_h: f32,
    cursor_y: &mut f32,
    max_w: u32,
) -> (f32, f32, f32, f32) {
    let r = el.rect;
    if r.width >= 12.0 && r.height >= 12.0 {
        let x = r.x.clamp(4.0, (max_w as f32) - 40.0);
        let y = r.y + bar_h + 6.0;
        let bw = r.width.clamp(48.0, (max_w as f32) - x - 4.0);
        let bh = r.height.clamp(22.0, 120.0);
        *cursor_y = (*cursor_y).max(y + bh + 10.0);
        (x, y, bw, bh)
    } else {
        // Fallback stacked layout when an element had zero intrinsic box.
        let x = 16.0;
        let y = *cursor_y;
        let bw = ((el.name.len() as f32) * 7.0 + 40.0).clamp(120.0, (max_w as f32) - 32.0);
        let bh = 24.0;
        *cursor_y += bh + 16.0;
        (x, y, bw, bh)
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_dom_boxes(
    pixmap: &mut Pixmap,
    doc: &Document,
    persona: &Persona,
    layout: &mut LayoutEngine,
    id: NodeId,
    bar_h: f32,
    max_w: u32,
    max_h: u32,
) {
    let Some(tag) = doc.tag_name(id) else {
        return;
    };
    if matches!(
        tag,
        "script" | "style" | "noscript" | "head" | "meta" | "link"
    ) {
        return;
    }
    let r = layout.rect_of(doc, persona, id);
    let y = r.y + bar_h + 6.0;
    if r.width >= 8.0 && r.height >= 8.0 && y < max_h as f32 {
        let x = r.x.clamp(2.0, (max_w as f32) - 4.0);
        let bw = r.width.min((max_w as f32) - x - 2.0);
        let bh = r.height.min((max_h as f32) - y);
        if matches!(
            tag,
            "div" | "section" | "article" | "main" | "header" | "form"
        ) {
            stroke_rect(pixmap, x, y, bw, bh, 1.0, rgba(226, 232, 240, 255));
        } else if matches!(tag, "h1" | "h2" | "h3" | "p") {
            let txt = doc.text_content(id);
            let trimmed = txt.split_whitespace().collect::<Vec<_>>().join(" ");
            if !trimmed.is_empty() {
                let scale = if tag == "h1" { 2 } else { 1 };
                draw_bitmap_text(
                    pixmap,
                    &trimmed,
                    (x as i32) + 4,
                    (y as i32) + 4,
                    scale,
                    rgba(15, 23, 42, 255),
                    bw.max(40.0) as u32,
                );
            }
        }
    }
    for child in doc.element_children(id) {
        draw_dom_boxes(pixmap, doc, persona, layout, child, bar_h, max_w, max_h);
    }
}

fn rgba(r: u8, g: u8, b: u8, a: u8) -> Color {
    Color::from_rgba8(r, g, b, a)
}

fn fill_solid(pixmap: &mut Pixmap, x: f32, y: f32, w: f32, h: f32, color: Color) {
    if let Some(rect) = Rect::from_xywh(x, y, w, h) {
        let mut paint = Paint::default();
        paint.set_color(color);
        pixmap.fill_rect(rect, &paint, Transform::identity(), None);
    }
}

fn stroke_rect(pixmap: &mut Pixmap, x: f32, y: f32, w: f32, h: f32, width: f32, color: Color) {
    if let Some(rect) = Rect::from_xywh(x, y, w, h) {
        let mut pb = PathBuilder::new();
        pb.push_rect(rect);
        if let Some(path) = pb.finish() {
            let mut paint = Paint::default();
            paint.set_color(color);
            let stroke = Stroke {
                width,
                ..Stroke::default()
            };
            pixmap.stroke_path(&path, &paint, &stroke, Transform::identity(), None);
        }
    }
}

fn encode_pixmap_png(pixmap: &Pixmap) -> Result<Vec<u8>, String> {
    let mut rgba_bytes = Vec::with_capacity((pixmap.width() * pixmap.height() * 4) as usize);
    for px in pixmap.pixels() {
        let c = px.demultiply();
        rgba_bytes.push(c.red());
        rgba_bytes.push(c.green());
        rgba_bytes.push(c.blue());
        rgba_bytes.push(c.alpha());
    }
    let mut buf = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut buf, pixmap.width(), pixmap.height());
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().map_err(|e| format!("png header: {e}"))?;
        writer
            .write_image_data(&rgba_bytes)
            .map_err(|e| format!("png write: {e}"))?;
    }
    Ok(buf)
}

/// Crisp embedded 5x7 uppercase/lowercase/digit bitmap text renderer so
/// wireframe PNGs are human- and vision-LLM-readable with zero font files.
fn draw_bitmap_text(
    pixmap: &mut Pixmap,
    text: &str,
    start_x: i32,
    start_y: i32,
    scale: i32,
    color: Color,
    max_width_px: u32,
) {
    let s = scale.max(1);
    let step = 6 * s;
    let mut cx = start_x;
    let limit_x = start_x + max_width_px as i32;
    let mut paint = Paint::default();
    paint.set_color(color);

    for ch in text.chars() {
        if cx + 5 * s > limit_x {
            break;
        }
        let rows = glyph_5x7(ch.to_ascii_uppercase());
        for (ry, &bits) in rows.iter().enumerate() {
            for rx in 0..5 {
                if (bits & (1 << (4 - rx))) != 0 {
                    let px = (cx + rx * s) as f32;
                    let py = (start_y + (ry as i32) * s) as f32;
                    if let Some(r) = Rect::from_xywh(px, py, s as f32, s as f32) {
                        pixmap.fill_rect(r, &paint, Transform::identity(), None);
                    }
                }
            }
        }
        cx += step;
    }
}

/// Compact 5x7 bitmap glyphs (5 bits wide, 7 rows tall).
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x0E, 0x10, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x01, 0x0E],
        '@' => [0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        '|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        '?' => [0x0E, 0x11, 0x02, 0x04, 0x04, 0x00, 0x04],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        ']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        '=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        ' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        _ => [0x00, 0x0E, 0x0A, 0x0A, 0x0E, 0x00, 0x00],
    }
}

#[cfg(test)]
mod tests {
    use lb_ax::SnapshotOptions;

    use super::*;

    #[test]
    fn renders_valid_wireframe_set_of_marks_png() {
        let doc = Document::parse_html(
            r#"<!doctype html><html><head><title>Search</title></head><body>
            <h1>Prague Apartments</h1>
            <input type="text" placeholder="City" value="Prague" style="width:200px;height:30px"/>
            <button style="width:100px;height:30px">Search</button>
            <a href="/detail/1">2+kk Vinohrady</a>
            </body></html>"#,
        );
        let persona = Persona::default_chrome();
        let mut layout = LayoutEngine::new();
        let snap = AxSnapshot::capture(
            &doc,
            &persona,
            &mut layout,
            "https://example.com/",
            &SnapshotOptions::default(),
        );
        let png = render_wireframe_png(
            &doc,
            &persona,
            &mut layout,
            &snap,
            &WireframeOptions {
                width: 640,
                height: 400,
                set_of_marks: true,
            },
        )
        .unwrap();
        // Valid PNG magic header + non-trivial encoded image
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert!(png.len() > 1000, "png too small: {}", png.len());
    }
}
