//! `html5ever` HTML5 parser wired directly into [`Document`].

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;

use html5ever::tendril::{StrTendril, TendrilSink};
use html5ever::tree_builder::{ElementFlags, NodeOrText, QuirksMode, TreeSink};
use html5ever::{Attribute, LocalName, Namespace as HtmlNs, ParseOpts, QualName, ns};
use markup5ever::interface::ElemName;

use crate::document::{Attr, Document, Namespace, NodeId, NodeKind};

/// Wrapper implementing `markup5ever::ElemName` by value.
#[derive(Debug, Clone)]
pub struct ArenaElemName {
    ns: HtmlNs,
    local: LocalName,
}

impl ElemName for ArenaElemName {
    fn ns(&self) -> &HtmlNs {
        &self.ns
    }

    fn local_name(&self) -> &LocalName {
        &self.local
    }
}

struct ArenaSink {
    doc: RefCell<Document>,
    /// Preserved `QualName` for every element node so `elem_name` is O(1) and exact.
    qual_names: RefCell<HashMap<NodeId, QualName>>,
    /// Associated template content fragment per `<template>` element.
    templates: RefCell<HashMap<NodeId, NodeId>>,
}

impl ArenaSink {
    fn new() -> Self {
        Self {
            doc: RefCell::new(Document::new()),
            qual_names: RefCell::new(HashMap::new()),
            templates: RefCell::new(HashMap::new()),
        }
    }

    fn append_node_or_text(&self, parent: NodeId, child: NodeOrText<NodeId>) {
        let mut doc = self.doc.borrow_mut();
        match child {
            NodeOrText::AppendNode(id) => {
                doc.append_child(parent, id);
            }
            NodeOrText::AppendText(text) => {
                if let Some(last) = doc.node(parent).last_child
                    && matches!(doc.node(last).kind, NodeKind::Text(_))
                {
                    doc.append_text_data(last, &text);
                    return;
                }
                let t = doc.create_text(text.to_string());
                doc.append_child(parent, t);
            }
        }
    }
}

impl TreeSink for ArenaSink {
    type Handle = NodeId;
    type Output = Document;
    type ElemName<'a>
        = ArenaElemName
    where
        Self: 'a;

    fn finish(self) -> Document {
        self.doc.into_inner()
    }

    fn parse_error(&self, _msg: Cow<'static, str>) {}

    fn get_document(&self) -> NodeId {
        NodeId::DOCUMENT
    }

    fn elem_name<'a>(&'a self, target: &'a NodeId) -> ArenaElemName {
        let names = self.qual_names.borrow();
        let qn = names
            .get(target)
            .expect("html5ever called elem_name on non-element node");
        ArenaElemName {
            ns: qn.ns.clone(),
            local: qn.local.clone(),
        }
    }

    fn create_element(&self, name: QualName, attrs: Vec<Attribute>, flags: ElementFlags) -> NodeId {
        let ns = if name.ns == ns!(html) {
            Namespace::Html
        } else if name.ns == ns!(svg) {
            Namespace::Svg
        } else if name.ns == ns!(mathml) {
            Namespace::MathMl
        } else {
            Namespace::Other(name.ns.to_string())
        };
        let converted: Vec<Attr> = attrs
            .into_iter()
            .map(|a| Attr {
                name: a.name.local.to_string(),
                value: a.value.to_string(),
            })
            .collect();
        let mut doc = self.doc.borrow_mut();
        let id = doc.create_element_ns(&name.local, ns, converted);
        if flags.template {
            let frag = doc.create_fragment();
            self.templates.borrow_mut().insert(id, frag);
        }
        drop(doc);
        self.qual_names.borrow_mut().insert(id, name);
        id
    }

    fn create_comment(&self, text: StrTendril) -> NodeId {
        self.doc.borrow_mut().create_comment(text.to_string())
    }

    fn create_pi(&self, target: StrTendril, data: StrTendril) -> NodeId {
        self.doc
            .borrow_mut()
            .create_comment(format!("?{target} {data}?"))
    }

    fn append(&self, parent: &NodeId, child: NodeOrText<NodeId>) {
        self.append_node_or_text(*parent, child);
    }

    fn append_based_on_parent_node(
        &self,
        element: &NodeId,
        prev_element: &NodeId,
        child: NodeOrText<NodeId>,
    ) {
        let has_parent = self.doc.borrow().node(*element).parent.is_some();
        if has_parent {
            self.append_before_sibling(element, child);
        } else {
            self.append_node_or_text(*prev_element, child);
        }
    }

    fn append_doctype_to_document(
        &self,
        name: StrTendril,
        public_id: StrTendril,
        system_id: StrTendril,
    ) {
        let mut doc = self.doc.borrow_mut();
        let dt = doc.create_doctype(
            name.to_string(),
            public_id.to_string(),
            system_id.to_string(),
        );
        doc.append_child(NodeId::DOCUMENT, dt);
    }

    fn get_template_contents(&self, target: &NodeId) -> NodeId {
        *self
            .templates
            .borrow()
            .get(target)
            .expect("html5ever called get_template_contents on non-template")
    }

    fn same_node(&self, x: &NodeId, y: &NodeId) -> bool {
        x == y
    }

    fn set_quirks_mode(&self, _mode: QuirksMode) {}

    fn append_before_sibling(&self, sibling: &NodeId, new_node: NodeOrText<NodeId>) {
        let mut doc = self.doc.borrow_mut();
        let Some(parent) = doc.node(*sibling).parent else {
            return;
        };
        match new_node {
            NodeOrText::AppendNode(id) => {
                doc.insert_before(parent, id, Some(*sibling));
            }
            NodeOrText::AppendText(text) => {
                if let Some(prev) = doc.node(*sibling).prev_sibling
                    && matches!(doc.node(prev).kind, NodeKind::Text(_))
                {
                    doc.append_text_data(prev, &text);
                    return;
                }
                let t = doc.create_text(text.to_string());
                doc.insert_before(parent, t, Some(*sibling));
            }
        }
    }

    fn add_attrs_if_missing(&self, target: &NodeId, attrs: Vec<Attribute>) {
        let mut doc = self.doc.borrow_mut();
        if let Some(el) = doc.node_mut(*target).as_element_mut() {
            for a in attrs {
                let name = a.name.local.to_string();
                if !el.has_attr(&name) {
                    el.set_attr(&name, a.value.to_string());
                }
            }
        }
    }

    fn remove_from_parent(&self, target: &NodeId) {
        self.doc.borrow_mut().detach(*target);
    }

    fn reparent_children(&self, node: &NodeId, new_parent: &NodeId) {
        let mut doc = self.doc.borrow_mut();
        let kids = doc.children(*node);
        for k in kids {
            doc.append_child(*new_parent, k);
        }
    }
}

impl Document {
    /// Parse a full HTML5 document string using `html5ever`.
    pub fn parse_html(html: &str) -> Self {
        let sink = ArenaSink::new();
        html5ever::parse_document(sink, ParseOpts::default()).one(html)
    }

    /// Parse an HTML5 fragment in the context of `context_tag` (e.g. `"div"` or `"tbody"`)
    /// and import the resulting nodes into `self`, returning their top-level [`NodeId`]s.
    pub fn parse_fragment_into(&mut self, html: &str, context_tag: &str) -> Vec<NodeId> {
        let sink = ArenaSink::new();
        let context = QualName::new(None, ns!(html), LocalName::from(context_tag));
        let temp = html5ever::parse_fragment(sink, ParseOpts::default(), context, Vec::new(), true)
            .one(html);
        // `parse_fragment` places the parsed nodes inside an implicit `<html>` root child.
        let container = temp.document_element().unwrap_or(NodeId::DOCUMENT);
        let mut imported = Vec::new();
        for child in temp.children(container) {
            imported.push(import_subtree(self, &temp, child));
        }
        imported
    }

    /// Replace all children of `element` by parsing `html` as an HTML5 fragment
    /// (`Element.innerHTML = html`).
    pub fn set_inner_html(&mut self, element: NodeId, html: &str) {
        let context_tag = self.tag_name(element).unwrap_or("div").to_owned();
        let nodes = self.parse_fragment_into(html, &context_tag);
        self.clear_children(element);
        for n in nodes {
            self.append_child(element, n);
        }
    }
}

fn import_subtree(dst: &mut Document, src: &Document, src_id: NodeId) -> NodeId {
    let new_id = match &src.node(src_id).kind {
        NodeKind::Element(el) => {
            dst.create_element_ns(&el.tag, el.namespace.clone(), el.attrs.clone())
        }
        NodeKind::Text(t) => dst.create_text(t.clone()),
        NodeKind::Comment(c) => dst.create_comment(c.clone()),
        NodeKind::DocumentType {
            name,
            public_id,
            system_id,
        } => dst.create_doctype(name.clone(), public_id.clone(), system_id.clone()),
        NodeKind::DocumentFragment | NodeKind::Document => dst.create_fragment(),
    };
    for child in src.children(src_id) {
        let child_new = import_subtree(dst, src, child);
        dst.append_child(new_id, child_new);
    }
    new_id
}
