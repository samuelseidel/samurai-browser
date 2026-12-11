//! Lazy CSS parser and cascade resolver over [`lb_dom::Document`] (ADR 0004).
//!
//! Stylesheets and computed styles are parsed and resolved only when JS or CDP
//! actually queries computed style or element geometry.

use std::collections::{BTreeMap, HashMap, HashSet};

use cssparser::{Parser, Token};
use lb_dom::{Document, NodeId};

/// A single CSS declaration (`property: value`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    pub property: String,
    pub value: String,
    pub important: bool,
}

/// A parsed CSS style rule (`selector { decls }`).
#[derive(Debug, Clone)]
pub struct StyleRule {
    pub selector: String,
    pub declarations: Vec<Declaration>,
    pub order: usize,
}

/// Computed style map for one element (lowercase CSS property names -> values).
#[derive(Debug, Clone, Default)]
pub struct ComputedStyle {
    pub props: BTreeMap<String, String>,
}

impl ComputedStyle {
    pub fn get(&self, prop: &str) -> &str {
        self.props
            .get(&prop.to_ascii_lowercase())
            .map_or("", String::as_str)
    }

    pub fn display(&self) -> &str {
        match self.get("display") {
            "" => "block",
            v => v,
        }
    }

    pub fn font_size_px(&self) -> f32 {
        parse_px(self.get("font-size")).unwrap_or(16.0)
    }

    pub fn font_family(&self) -> &str {
        match self.get("font-family") {
            "" => "sans-serif",
            v => v,
        }
    }
}

/// Parse all `<style>` elements in `doc` into an ordered rule list.
pub fn collect_document_rules(doc: &Document) -> Vec<StyleRule> {
    let mut rules = Vec::new();
    let mut order = 0usize;
    for style_id in doc.get_elements_by_tag_name(doc.root(), "style") {
        let css = doc.text_content(style_id);
        parse_stylesheet(&css, &mut rules, &mut order);
    }
    rules
}

/// Parse a CSS stylesheet string into style rules (using `cssparser` for
/// comment/string-aware tokenization so braces inside strings don't break).
pub fn parse_stylesheet(css: &str, out: &mut Vec<StyleRule>, order: &mut usize) {
    let mut parser = Parser::new(css);
    let mut sel_buf = String::new();

    while !parser.is_exhausted() {
        let tok = match parser.next() {
            Ok(t) => t.clone(),
            Err(_) => break,
        };
        match tok {
            Token::AtKeyword(_) => {
                // Skip @media / @keyframes / @import block gracefully.
                while let Ok(t) = parser.next() {
                    match t {
                        Token::Semicolon => break,
                        Token::CurlyBracketBlock => {
                            let _ = parser.parse_nested_block(
                                |p| -> Result<(), cssparser::ParseError<()>> {
                                    while p.next().is_ok() {}
                                    Ok(())
                                },
                            );
                            break;
                        }
                        _ => {}
                    }
                }
                sel_buf.clear();
            }
            Token::CurlyBracketBlock => {
                let selector = sel_buf.trim().to_owned();
                sel_buf.clear();
                let mut decls = Vec::new();
                let _ = parser.parse_nested_block(|p| -> Result<(), cssparser::ParseError<()>> {
                    let start = p.position();
                    while p.next().is_ok() {}
                    let block_text = p.slice_from(start);
                    decls = parse_declarations(block_text);
                    Ok(())
                });
                if !selector.is_empty() && !decls.is_empty() {
                    *order += 1;
                    out.push(StyleRule {
                        selector,
                        declarations: decls,
                        order: *order,
                    });
                }
            }
            other => {
                append_token(&mut sel_buf, &other);
            }
        }
    }
}

/// Parse a semicolon-separated declaration list (from a rule block or inline `style="..."`).
pub fn parse_declarations(input: &str) -> Vec<Declaration> {
    let mut out = Vec::new();
    for part in input.split(';') {
        let Some((name, val)) = part.split_once(':') else {
            continue;
        };
        let prop = name.trim().to_ascii_lowercase();
        let raw_val = val.trim();
        if prop.is_empty() || raw_val.is_empty() {
            continue;
        }
        let (value, important) = match raw_val.strip_suffix("!important") {
            Some(v) => (v.trim().to_owned(), true),
            None => (raw_val.to_owned(), false),
        };
        out.push(Declaration {
            property: prop,
            value,
            important,
        });
    }
    out
}

/// Fast rightmost-selector bucketed index over document [`StyleRule`]s.
///
/// Turns O(N * R) full-stylesheet scans into O(N * k) where `k` is typically
/// 2–15 candidate rules matching the element's `#id`, `.class`, or `tag`.
#[derive(Debug, Clone, Default)]
pub struct RuleIndex {
    pub rules: Vec<StyleRule>,
    by_id: HashMap<String, Vec<usize>>,
    by_class: HashMap<String, Vec<usize>>,
    by_tag: HashMap<String, Vec<usize>>,
    universal: Vec<usize>,
}

impl RuleIndex {
    pub fn build(rules: Vec<StyleRule>) -> Self {
        let mut by_id: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_class: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_tag: HashMap<String, Vec<usize>> = HashMap::new();
        let mut universal: Vec<usize> = Vec::new();

        for (idx, rule) in rules.iter().enumerate() {
            match extract_rightmost_key(&rule.selector) {
                SelectorKey::Id(id) => by_id.entry(id).or_default().push(idx),
                SelectorKey::Class(cls) => by_class.entry(cls).or_default().push(idx),
                SelectorKey::Tag(tag) => by_tag.entry(tag).or_default().push(idx),
                SelectorKey::Universal => universal.push(idx),
            }
        }
        Self {
            rules,
            by_id,
            by_class,
            by_tag,
            universal,
        }
    }

    pub fn clear(&mut self) {
        self.rules.clear();
        self.by_id.clear();
        self.by_class.clear();
        self.by_tag.clear();
        self.universal.clear();
    }

    fn candidates_for(&self, doc: &Document, node: NodeId) -> Vec<usize> {
        let mut out = Vec::new();
        if let Some(id) = doc.get_attribute(node, "id")
            && let Some(v) = self.by_id.get(id.trim())
        {
            out.extend_from_slice(v);
        }
        if let Some(cls_attr) = doc.get_attribute(node, "class") {
            for cls in cls_attr.split_whitespace() {
                if let Some(v) = self.by_class.get(cls) {
                    out.extend_from_slice(v);
                }
            }
        }
        if let Some(tag) = doc.tag_name(node)
            && let Some(v) = self.by_tag.get(&tag.to_ascii_lowercase())
        {
            out.extend_from_slice(v);
        }
        if !self.universal.is_empty() {
            out.extend_from_slice(&self.universal);
        }
        if out.len() > 1 {
            let mut seen = HashSet::with_capacity(out.len());
            out.retain(|i| seen.insert(*i));
        }
        out
    }
}

enum SelectorKey {
    Id(String),
    Class(String),
    Tag(String),
    Universal,
}

fn extract_rightmost_key(selector: &str) -> SelectorKey {
    let rightmost = selector
        .rsplit([' ', '\t', '\n', '\r', '>', '+', '~'])
        .find(|s| !s.is_empty())
        .unwrap_or("");
    if rightmost.is_empty() || rightmost == "*" || rightmost.contains(":not(") {
        return SelectorKey::Universal;
    }
    if let Some(pos) = rightmost.find('#') {
        let rest = &rightmost[pos + 1..];
        let ident: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if !ident.is_empty() {
            return SelectorKey::Id(ident);
        }
    }
    if let Some(pos) = rightmost.find('.') {
        let rest = &rightmost[pos + 1..];
        let ident: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if !ident.is_empty() {
            return SelectorKey::Class(ident);
        }
    }
    let tag: String = rightmost
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if !tag.is_empty() {
        return SelectorKey::Tag(tag.to_ascii_lowercase());
    }
    SelectorKey::Universal
}

/// Fast indexed style computation. When `parent` is provided (top-down layout
/// walk), inherited typography/visibility properties are copied in O(1) without
/// re-matching ancestors.
pub fn compute_style_indexed(
    doc: &Document,
    node: NodeId,
    index: &RuleIndex,
    parent: Option<&ComputedStyle>,
) -> ComputedStyle {
    let mut style = ComputedStyle::default();

    // Minimal HTML UA defaults (display & typography).
    if let Some(tag) = doc.tag_name(node) {
        let default_display =
            match tag {
                "head" | "script" | "style" | "meta" | "link" | "title" | "noscript"
                | "template" => "none",
                "span" | "a" | "b" | "strong" | "i" | "em" | "small" | "label" | "code"
                | "abbr" => "inline",
                "img" | "input" | "button" | "select" | "textarea" | "canvas" => "inline-block",
                _ => "block",
            };
        style.props.insert("display".into(), default_display.into());
        style.props.insert("visibility".into(), "visible".into());
        style.props.insert("opacity".into(), "1".into());
        style.props.insert("font-size".into(), "16px".into());
        style
            .props
            .insert("font-family".into(), "sans-serif".into());
    }

    if let Some(p) = parent {
        for (k, v) in &p.props {
            if is_inherited(k) {
                style.props.insert(k.clone(), v.clone());
            }
        }
    } else {
        let mut chain = Vec::new();
        let mut cur = doc.node(node).parent;
        while let Some(p) = cur {
            if doc.node(p).is_element() {
                chain.push(p);
            }
            cur = doc.node(p).parent;
        }
        for anc in chain.into_iter().rev() {
            apply_matching_rules_indexed(doc, anc, index, &mut style, true);
        }
    }

    apply_matching_rules_indexed(doc, node, index, &mut style, false);
    if doc.has_attribute(node, "hidden") {
        style.props.insert("display".into(), "none".into());
    }
    style
}

/// Lazily resolve the [`ComputedStyle`] for `node` given document rules + inline `style` + UA defaults.
pub fn compute_style(doc: &Document, node: NodeId, rules: &[StyleRule]) -> ComputedStyle {
    let index = RuleIndex::build(rules.to_vec());
    compute_style_indexed(doc, node, &index, None)
}

fn apply_matching_rules_indexed(
    doc: &Document,
    node: NodeId,
    index: &RuleIndex,
    style: &mut ComputedStyle,
    inherited_only: bool,
) {
    let mut matched: Vec<((u32, usize), &Declaration)> = Vec::new();
    for idx in index.candidates_for(doc, node) {
        let rule = &index.rules[idx];
        if doc.matches_selector(node, &rule.selector).unwrap_or(false) {
            let spec = rough_specificity(&rule.selector);
            for decl in &rule.declarations {
                if !inherited_only || is_inherited(&decl.property) {
                    matched.push(((spec, rule.order), decl));
                }
            }
        }
    }
    matched.sort_by_key(|(k, d)| (d.important, *k));
    for (_, decl) in matched {
        style
            .props
            .insert(decl.property.clone(), decl.value.clone());
    }
    if let Some(inline) = doc.get_attribute(node, "style") {
        for decl in parse_declarations(inline) {
            if !inherited_only || is_inherited(&decl.property) {
                style.props.insert(decl.property, decl.value);
            }
        }
    }
}

fn is_inherited(prop: &str) -> bool {
    matches!(
        prop,
        "font-family"
            | "font-size"
            | "font-weight"
            | "font-style"
            | "color"
            | "visibility"
            | "line-height"
    )
}

fn rough_specificity(sel: &str) -> u32 {
    let ids = sel.matches('#').count() as u32;
    let classes =
        (sel.matches('.').count() + sel.matches('[').count() + sel.matches(':').count()) as u32;
    ids * 100 + classes * 10 + 1
}

/// Parse a CSS `<length>` in px (or pt/em/rem approximations) to `f32`.
pub fn parse_px(val: &str) -> Option<f32> {
    let s = val.trim().to_ascii_lowercase();
    if s == "0" {
        return Some(0.0);
    }
    if let Some(n) = s.strip_suffix("px") {
        return n.trim().parse().ok();
    }
    if let Some(n) = s.strip_suffix("pt") {
        return n.trim().parse::<f32>().ok().map(|v| v * 96.0 / 72.0);
    }
    if let Some(n) = s.strip_suffix("rem").or_else(|| s.strip_suffix("em")) {
        return n.trim().parse::<f32>().ok().map(|v| v * 16.0);
    }
    None
}

fn append_token(buf: &mut String, tok: &Token<'_>) {
    match tok {
        Token::Ident(s) => buf.push_str(s),
        Token::Hash(s) | Token::IDHash(s) => {
            buf.push('#');
            buf.push_str(s);
        }
        Token::Delim(c) => buf.push(*c),
        Token::WhiteSpace(_) => buf.push(' '),
        Token::Colon => buf.push(':'),
        Token::Comma => buf.push(','),
        Token::QuotedString(s) => {
            buf.push('"');
            buf.push_str(s);
            buf.push('"');
        }
        Token::Number { value, .. } => buf.push_str(&value.to_string()),
        Token::SquareBracketBlock => buf.push('['),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_stylesheet_and_inline_cascade() {
        let doc = Document::parse_html(
            r#"<!doctype html><html><head><style>
                body { font-family: Arial; font-size: 14px; }
                .box { width: 200px; height: 80px; display: flex; }
                #hero { width: 320px; }
            </style></head><body><div id="hero" class="box" style="height: 120px">hi</div></body></html>"#,
        );
        let rules = collect_document_rules(&doc);
        let hero = doc.get_element_by_id("hero").unwrap();
        let st = compute_style(&doc, hero, &rules);
        assert_eq!(st.display(), "flex");
        assert_eq!(st.get("width"), "320px");
        assert_eq!(st.get("height"), "120px");
        assert_eq!(st.font_family(), "Arial");
        assert_eq!(st.font_size_px(), 14.0);
    }
}
