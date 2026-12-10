//! HTML5 serialization (`to_html`, `inner_html`, `outer_html`) and visible text
//! extraction (`to_text`).

use crate::document::{Document, Namespace, NodeId, NodeKind};

/// HTML5 void elements (serialized without a closing tag).
const VOID_ELEMENTS: &[&str] = &[
    "area", "base", "basefont", "bgsound", "br", "col", "embed", "frame", "hr", "img", "input",
    "keygen", "link", "meta", "param", "source", "track", "wbr",
];

/// Raw-text HTML elements whose child text nodes are not entity-escaped.
const RAW_TEXT_ELEMENTS: &[&str] = &[
    "style",
    "script",
    "xmp",
    "iframe",
    "noembed",
    "noframes",
    "plaintext",
    "noscript",
];

/// Block-level tags that start a new line in `to_text()` output.
const BLOCK_TAGS: &[&str] = &[
    "address",
    "article",
    "aside",
    "blockquote",
    "br",
    "dd",
    "details",
    "dialog",
    "div",
    "dl",
    "dt",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hgroup",
    "hr",
    "li",
    "main",
    "nav",
    "ol",
    "p",
    "pre",
    "section",
    "table",
    "title",
    "tr",
    "ul",
];

impl Document {
    /// Serialize the full document to HTML5.
    pub fn to_html(&self) -> String {
        let mut out = String::new();
        for child in self.children(NodeId::DOCUMENT) {
            self.serialize_node(child, &mut out);
        }
        out
    }

    /// Serialize `node` and its descendants (`outerHTML`).
    pub fn outer_html(&self, node: NodeId) -> String {
        let mut out = String::new();
        self.serialize_node(node, &mut out);
        out
    }

    /// Serialize only the children of `node` (`innerHTML`).
    pub fn inner_html(&self, node: NodeId) -> String {
        let mut out = String::new();
        let raw_text = self
            .node(node)
            .as_element()
            .is_some_and(|e| e.namespace == Namespace::Html && is_raw_text(&e.tag));
        for child in self.children(node) {
            self.serialize_node_with_raw(child, raw_text, &mut out);
        }
        out
    }

    fn serialize_node(&self, id: NodeId, out: &mut String) {
        self.serialize_node_with_raw(id, false, out);
    }

    fn serialize_node_with_raw(&self, id: NodeId, parent_raw: bool, out: &mut String) {
        match &self.node(id).kind {
            NodeKind::Document | NodeKind::DocumentFragment => {
                for child in self.children(id) {
                    self.serialize_node(child, out);
                }
            }
            NodeKind::DocumentType { name, .. } => {
                out.push_str("<!DOCTYPE ");
                if name.is_empty() {
                    out.push_str("html");
                } else {
                    out.push_str(name);
                }
                out.push('>');
            }
            NodeKind::Comment(c) => {
                out.push_str("<!--");
                out.push_str(c);
                out.push_str("-->");
            }
            NodeKind::Text(t) => {
                if parent_raw {
                    out.push_str(t);
                } else {
                    escape_text(t, out);
                }
            }
            NodeKind::Element(el) => {
                out.push('<');
                out.push_str(&el.tag);
                for attr in &el.attrs {
                    out.push(' ');
                    out.push_str(&attr.name);
                    out.push_str("=\"");
                    escape_attr(&attr.value, out);
                    out.push('"');
                }
                out.push('>');
                if el.namespace == Namespace::Html && is_void(&el.tag) {
                    return;
                }
                let raw = el.namespace == Namespace::Html && is_raw_text(&el.tag);
                for child in self.children(id) {
                    self.serialize_node_with_raw(child, raw, out);
                }
                out.push_str("</");
                out.push_str(&el.tag);
                out.push('>');
            }
        }
    }

    /// Extract visible text from the document, skipping `<script>`, `<style>`,
    /// `<noscript>`, and `<template>`, and placing block elements on new lines.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        self.extract_text(NodeId::DOCUMENT, &mut out);
        out
    }

    /// Extract visible text starting at `root` (`innerText`-like).
    pub fn node_to_text(&self, root: NodeId) -> String {
        let mut out = String::new();
        self.extract_text(root, &mut out);
        out
    }

    fn extract_text(&self, id: NodeId, out: &mut String) {
        match &self.node(id).kind {
            NodeKind::Text(t) => {
                out.push_str(t);
            }
            NodeKind::Element(el) => {
                if matches!(
                    el.tag.as_str(),
                    "script" | "style" | "noscript" | "template"
                ) {
                    return;
                }
                let is_block = BLOCK_TAGS.contains(&el.tag.as_str());
                if is_block && !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                if el.tag == "br" {
                    return;
                }
                for child in self.children(id) {
                    self.extract_text(child, out);
                }
                if is_block && !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            NodeKind::Document | NodeKind::DocumentFragment => {
                for child in self.children(id) {
                    self.extract_text(child, out);
                }
            }
            NodeKind::Comment(_) | NodeKind::DocumentType { .. } => {}
        }
    }
}

fn is_void(tag: &str) -> bool {
    VOID_ELEMENTS.contains(&tag)
}

fn is_raw_text(tag: &str) -> bool {
    RAW_TEXT_ELEMENTS.contains(&tag)
}

fn escape_text(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\u{00A0}' => out.push_str("&nbsp;"),
            c => out.push(c),
        }
    }
}

fn escape_attr(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\u{00A0}' => out.push_str("&nbsp;"),
            c => out.push(c),
        }
    }
}
