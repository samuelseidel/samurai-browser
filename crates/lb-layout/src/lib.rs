//! Lazy on-demand layout engine using `taffy` (block/flex/grid) and
//! persona-scoped font metric tables (ADR 0004).
//!
//! Layout is never computed unless JS or CDP asks for geometry
//! (`getBoundingClientRect`, `offsetWidth`, `elementFromPoint`). Cached boxes
//! are automatically invalidated on [`Document::mutation_version`] change and
//! can be dropped when idle.

use std::collections::HashMap;

use lb_css::{ComputedStyle, RuleIndex, collect_document_rules, compute_style_indexed, parse_px};
use lb_dom::{Document, NodeId};
use lb_persona::Persona;
use taffy::prelude::*;

/// Computed viewport-relative box (`DOMRect`).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct LayoutRect {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

/// Compact per-font advance/ascent/descent metrics (normalized to 1em = 1.0).
#[derive(Debug, Clone, Copy)]
pub struct FontMetrics {
    pub avg_advance: f32,
    pub line_height: f32,
}

/// Look up deterministic metrics for a font family filtered by `persona.fonts`.
/// If none of the requested families are in `persona.fonts`, falls back to the
/// requested generic family (`serif`, `monospace`, `sans-serif`) so font-width
/// probes reflect the persona's actual installed font list.
pub fn resolve_font_metrics(font_family_css: &str, persona_fonts: &[String]) -> FontMetrics {
    for raw in font_family_css.split(',') {
        let name = raw.trim().trim_matches(|c| c == '"' || c == '\'');
        if name.is_empty() {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        let is_generic = matches!(
            lower.as_str(),
            "sans-serif" | "serif" | "monospace" | "cursive" | "fantasy" | "system-ui"
        );
        let installed = is_generic || persona_fonts.iter().any(|f| f.eq_ignore_ascii_case(name));
        if installed {
            return metrics_for_family(&lower);
        }
    }
    metrics_for_family("sans-serif")
}

fn metrics_for_family(lower: &str) -> FontMetrics {
    match lower {
        "arial" | "helvetica" => FontMetrics {
            avg_advance: 0.525,
            line_height: 1.15,
        },
        "times new roman" | "serif" => FontMetrics {
            avg_advance: 0.468,
            line_height: 1.15,
        },
        "courier new" | "monospace" => FontMetrics {
            avg_advance: 0.600,
            line_height: 1.13,
        },
        "consolas" => FontMetrics {
            avg_advance: 0.550,
            line_height: 1.17,
        },
        "verdana" => FontMetrics {
            avg_advance: 0.592,
            line_height: 1.21,
        },
        "georgia" => FontMetrics {
            avg_advance: 0.514,
            line_height: 1.14,
        },
        "tahoma" => FontMetrics {
            avg_advance: 0.548,
            line_height: 1.20,
        },
        "trebuchet ms" => FontMetrics {
            avg_advance: 0.518,
            line_height: 1.16,
        },
        "segoe ui" | "system-ui" => FontMetrics {
            avg_advance: 0.495,
            line_height: 1.33,
        },
        "calibri" => FontMetrics {
            avg_advance: 0.486,
            line_height: 1.22,
        },
        "cambria" => FontMetrics {
            avg_advance: 0.502,
            line_height: 1.18,
        },
        "roboto" => FontMetrics {
            avg_advance: 0.508,
            line_height: 1.17,
        },
        "sf pro" | "-apple-system" => FontMetrics {
            avg_advance: 0.504,
            line_height: 1.20,
        },
        "dejavu sans" => FontMetrics {
            avg_advance: 0.578,
            line_height: 1.16,
        },
        "liberation sans" => FontMetrics {
            avg_advance: 0.525,
            line_height: 1.15,
        },
        _ => FontMetrics {
            avg_advance: 0.520,
            line_height: 1.20,
        },
    }
}

/// Measure text width/height in pixels for a given CSS `font-family` and `font-size`.
pub fn measure_text(
    text: &str,
    font_family_css: &str,
    font_size_px: f32,
    persona: &Persona,
) -> (f32, f32) {
    let m = resolve_font_metrics(font_family_css, &persona.fonts);
    let chars = text.chars().count() as f32;
    let w = chars * font_size_px * m.avg_advance;
    let h = font_size_px * m.line_height;
    (w, h)
}

/// Cached lazy layout tree for a [`Document`].
#[derive(Default)]
pub struct LayoutEngine {
    cached_version: Option<u64>,
    rules_version: Option<u64>,
    rects: HashMap<NodeId, LayoutRect>,
    rule_index: RuleIndex,
}

impl LayoutEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop cached boxes and parsed rules (e.g. on idle memory pressure).
    pub fn clear(&mut self) {
        self.cached_version = None;
        self.rules_version = None;
        self.rects.clear();
        self.rule_index.clear();
    }

    fn ensure_rules(&mut self, doc: &Document) {
        if self.rules_version != Some(doc.mutation_version) {
            self.rule_index = RuleIndex::build(collect_document_rules(doc));
            self.rules_version = Some(doc.mutation_version);
        }
    }

    /// Return the computed [`LayoutRect`] for `node`, computing layout lazily
    /// only if the document has mutated since the last layout pass.
    pub fn rect_of(&mut self, doc: &Document, persona: &Persona, node: NodeId) -> LayoutRect {
        self.ensure_layout(doc, persona);
        self.rects.get(&node).copied().unwrap_or_default()
    }

    /// Return computed CSS style for `node` (reusing indexed document rules).
    pub fn computed_style(&mut self, doc: &Document, node: NodeId) -> ComputedStyle {
        self.ensure_rules(doc);
        compute_style_indexed(doc, node, &self.rule_index, None)
    }

    /// Simple hit-test: deepest element whose computed box contains `(x, y)`.
    pub fn element_from_point(
        &mut self,
        doc: &Document,
        persona: &Persona,
        x: f32,
        y: f32,
    ) -> Option<NodeId> {
        self.ensure_layout(doc, persona);
        let mut hit = None;
        for id in doc.descendants(doc.root()) {
            if let Some(r) = self.rects.get(&id)
                && r.width > 0.0
                && r.height > 0.0
                && x >= r.x
                && x <= r.x + r.width
                && y >= r.y
                && y <= r.y + r.height
            {
                hit = Some(id);
            }
        }
        hit
    }

    fn ensure_layout(&mut self, doc: &Document, persona: &Persona) {
        if self.cached_version == Some(doc.mutation_version) {
            return;
        }
        self.rects.clear();
        self.ensure_rules(doc);

        let Some(root_el) = doc.body().or_else(|| doc.document_element()) else {
            self.cached_version = Some(doc.mutation_version);
            return;
        };

        let mut taffy: TaffyTree<()> = TaffyTree::new();
        let mut dom_to_taffy: HashMap<NodeId, taffy::NodeId> = HashMap::new();
        let mut remaining_nodes = 4_000usize;
        let root_taffy = build_taffy_subtree(
            doc,
            persona,
            &self.rule_index,
            None,
            root_el,
            &mut taffy,
            &mut dom_to_taffy,
            &mut remaining_nodes,
        );

        let vw = persona.screen.inner_width as f32;
        let vh = persona.screen.inner_height as f32;
        let _ = taffy.compute_layout(
            root_taffy,
            Size {
                width: AvailableSpace::Definite(vw),
                height: AvailableSpace::Definite(vh),
            },
        );

        collect_rects(
            doc,
            root_el,
            &taffy,
            &dom_to_taffy,
            0.0,
            0.0,
            &mut self.rects,
        );
        self.cached_version = Some(doc.mutation_version);
    }
}

#[allow(clippy::too_many_arguments)]
fn build_taffy_subtree(
    doc: &Document,
    persona: &Persona,
    index: &RuleIndex,
    parent_style: Option<&ComputedStyle>,
    dom_id: NodeId,
    taffy: &mut TaffyTree<()>,
    map: &mut HashMap<NodeId, taffy::NodeId>,
    remaining_nodes: &mut usize,
) -> taffy::NodeId {
    let cs = compute_style_indexed(doc, dom_id, index, parent_style);
    let mut style = taffy_style_from_css(&cs);

    if cs.display() == "none" || *remaining_nodes == 0 {
        let tid = taffy.new_leaf(style).expect("taffy leaf");
        map.insert(dom_id, tid);
        return tid;
    }
    *remaining_nodes = remaining_nodes.saturating_sub(1);

    let elem_kids = doc.element_children(dom_id);
    if elem_kids.is_empty() {
        // Leaf element: estimate intrinsic size from direct text content or canvas/img attributes.
        let text = doc.text_content(dom_id);
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            let (tw, th) = measure_text(trimmed, cs.font_family(), cs.font_size_px(), persona);
            if style.size.width == Dimension::auto() {
                style.size.width = Dimension::length(tw);
            }
            if style.size.height == Dimension::auto() {
                style.size.height = Dimension::length(th);
            }
        } else if matches!(doc.tag_name(dom_id), Some("canvas" | "img")) {
            let w = doc
                .get_attribute(dom_id, "width")
                .and_then(|s| s.parse::<f32>().ok())
                .unwrap_or(300.0);
            let h = doc
                .get_attribute(dom_id, "height")
                .and_then(|s| s.parse::<f32>().ok())
                .unwrap_or(150.0);
            if style.size.width == Dimension::auto() {
                style.size.width = Dimension::length(w);
            }
            if style.size.height == Dimension::auto() {
                style.size.height = Dimension::length(h);
            }
        }
        let tid = taffy.new_leaf(style).expect("taffy leaf");
        map.insert(dom_id, tid);
        return tid;
    }

    let mut child_ids = Vec::with_capacity(elem_kids.len());
    for k in elem_kids {
        if *remaining_nodes == 0 {
            break;
        }
        child_ids.push(build_taffy_subtree(
            doc,
            persona,
            index,
            Some(&cs),
            k,
            taffy,
            map,
            remaining_nodes,
        ));
    }
    let tid = taffy
        .new_with_children(style, &child_ids)
        .expect("taffy node");
    map.insert(dom_id, tid);
    tid
}

fn taffy_style_from_css(cs: &ComputedStyle) -> Style {
    let mut s = Style {
        box_sizing: if cs.get("box-sizing").eq_ignore_ascii_case("border-box") {
            BoxSizing::BorderBox
        } else {
            BoxSizing::ContentBox
        },
        ..Style::default()
    };
    match cs.display() {
        "none" => s.display = Display::None,
        "flex" | "inline-flex" => s.display = Display::Flex,
        "grid" | "inline-grid" => s.display = Display::Grid,
        _ => s.display = Display::Block,
    }
    if cs.get("position") == "absolute" || cs.get("position") == "fixed" {
        s.position = Position::Absolute;
    }
    if cs.get("flex-direction") == "column" {
        s.flex_direction = FlexDirection::Column;
    }
    if let Some(w) = parse_px(cs.get("width")) {
        s.size.width = Dimension::length(w);
    }
    if let Some(h) = parse_px(cs.get("height")) {
        s.size.height = Dimension::length(h);
    }
    if let Some(p) = parse_px(cs.get("padding")) {
        s.padding = Rect::length(p);
    }
    if let Some(m) = parse_px(cs.get("margin")) {
        s.margin = Rect::length(m);
    }
    if let Some(g) = parse_px(cs.get("gap")) {
        s.gap = Size::length(g);
    }
    s
}

fn collect_rects(
    doc: &Document,
    dom_id: NodeId,
    taffy: &TaffyTree<()>,
    map: &HashMap<NodeId, taffy::NodeId>,
    offset_x: f32,
    offset_y: f32,
    out: &mut HashMap<NodeId, LayoutRect>,
) {
    let Some(&tid) = map.get(&dom_id) else {
        return;
    };
    let Ok(layout) = taffy.layout(tid) else {
        return;
    };
    let abs_x = offset_x + layout.location.x;
    let abs_y = offset_y + layout.location.y;
    out.insert(
        dom_id,
        LayoutRect {
            x: abs_x,
            y: abs_y,
            width: layout.size.width,
            height: layout.size.height,
        },
    );
    for child in doc.element_children(dom_id) {
        collect_rects(doc, child, taffy, map, abs_x, abs_y, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_taffy_boxes_and_persona_font_width_differences() {
        let doc = Document::parse_html(
            r#"<!doctype html><html><body>
                <span id="arial" style="font-family: 'Arial', sans-serif; font-size: 72px;">mmmmmmmmmmlli</span>
                <span id="missing" style="font-family: 'NonExistentFontXYZ', 'Times New Roman'; font-size: 72px;">mmmmmmmmmmlli</span>
                <div id="box" style="width: 240px; height: 90px;"></div>
            </body></html>"#,
        );
        let persona = Persona::default_chrome();
        let mut engine = LayoutEngine::new();

        let box_rect = engine.rect_of(&doc, &persona, doc.get_element_by_id("box").unwrap());
        assert_eq!(box_rect.width, 240.0);
        assert_eq!(box_rect.height, 90.0);

        let arial_rect = engine.rect_of(&doc, &persona, doc.get_element_by_id("arial").unwrap());
        let times_rect = engine.rect_of(&doc, &persona, doc.get_element_by_id("missing").unwrap());
        assert!(
            arial_rect.width > times_rect.width,
            "Arial ({}) should measure wider than Times New Roman fallback ({})",
            arial_rect.width,
            times_rect.width
        );
    }
}
