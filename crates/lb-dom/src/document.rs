//! Compact arena-allocated DOM tree.
//!
//! Each [`Document`] owns all of its nodes in a single `Vec<Node>`, addressed
//! by `u32` [`NodeId`] handles and linked with intrusive parent/child/sibling
//! indices. Dropping a document frees the whole tree in one step with zero
//! reference-count cycles.

use std::fmt;

/// Compact node handle inside a [`Document`] arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(pub u32);

impl NodeId {
    pub const DOCUMENT: Self = Self(0);

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Node({})", self.0)
    }
}

/// Element namespace.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Namespace {
    #[default]
    Html,
    Svg,
    MathMl,
    Other(String),
}

impl Namespace {
    pub fn uri(&self) -> &str {
        match self {
            Self::Html => "http://www.w3.org/1999/xhtml",
            Self::Svg => "http://www.w3.org/2000/svg",
            Self::MathMl => "http://www.w3.org/1998/Math/MathML",
            Self::Other(s) => s.as_str(),
        }
    }

    pub fn from_uri(uri: &str) -> Self {
        match uri {
            "" | "http://www.w3.org/1999/xhtml" => Self::Html,
            "http://www.w3.org/2000/svg" => Self::Svg,
            "http://www.w3.org/1998/Math/MathML" => Self::MathMl,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// An element attribute in insertion order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attr {
    pub name: String,
    pub value: String,
}

/// Element-specific payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementData {
    /// Lowercase ASCII tag name for HTML elements, original case for SVG/foreign.
    pub tag: String,
    pub namespace: Namespace,
    pub attrs: Vec<Attr>,
}

impl ElementData {
    pub fn get_attr(&self, name: &str) -> Option<&str> {
        let html = self.namespace == Namespace::Html;
        self.attrs
            .iter()
            .find(|a| {
                if html {
                    a.name.eq_ignore_ascii_case(name)
                } else {
                    a.name == name
                }
            })
            .map(|a| a.value.as_str())
    }

    pub fn set_attr(&mut self, name: &str, value: impl Into<String>) {
        let html = self.namespace == Namespace::Html;
        let value = value.into();
        if let Some(existing) = self.attrs.iter_mut().find(|a| {
            if html {
                a.name.eq_ignore_ascii_case(name)
            } else {
                a.name == name
            }
        }) {
            existing.value = value;
        } else {
            let stored_name = if html {
                name.to_ascii_lowercase()
            } else {
                name.to_owned()
            };
            self.attrs.push(Attr {
                name: stored_name,
                value,
            });
        }
    }

    pub fn remove_attr(&mut self, name: &str) -> bool {
        let html = self.namespace == Namespace::Html;
        if let Some(pos) = self.attrs.iter().position(|a| {
            if html {
                a.name.eq_ignore_ascii_case(name)
            } else {
                a.name == name
            }
        }) {
            self.attrs.remove(pos);
            true
        } else {
            false
        }
    }

    pub fn has_attr(&self, name: &str) -> bool {
        self.get_attr(name).is_some()
    }

    pub fn id(&self) -> Option<&str> {
        self.get_attr("id").filter(|s| !s.is_empty())
    }

    pub fn has_class(&self, class: &str) -> bool {
        if class.is_empty() {
            return false;
        }
        self.get_attr("class")
            .is_some_and(|c| c.split_ascii_whitespace().any(|tok| tok == class))
    }

    pub fn classes(&self) -> Vec<&str> {
        self.get_attr("class")
            .map(|c| c.split_ascii_whitespace().collect())
            .unwrap_or_default()
    }
}

/// Discriminant and payload for a DOM node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeKind {
    Document,
    DocumentType {
        name: String,
        public_id: String,
        system_id: String,
    },
    Element(ElementData),
    Text(String),
    Comment(String),
    DocumentFragment,
}

impl NodeKind {
    /// Standard DOM `nodeType` integer.
    pub const fn node_type(&self) -> u16 {
        match self {
            Self::Element(_) => 1,
            Self::Text(_) => 3,
            Self::Comment(_) => 8,
            Self::Document => 9,
            Self::DocumentType { .. } => 10,
            Self::DocumentFragment => 11,
        }
    }
}

/// One node stored in [`Document::nodes`].
#[derive(Debug, Clone)]
pub struct Node {
    pub id: NodeId,
    pub kind: NodeKind,
    pub parent: Option<NodeId>,
    pub first_child: Option<NodeId>,
    pub last_child: Option<NodeId>,
    pub prev_sibling: Option<NodeId>,
    pub next_sibling: Option<NodeId>,
}

impl Node {
    pub fn as_element(&self) -> Option<&ElementData> {
        match &self.kind {
            NodeKind::Element(e) => Some(e),
            _ => None,
        }
    }

    pub fn as_element_mut(&mut self) -> Option<&mut ElementData> {
        match &mut self.kind {
            NodeKind::Element(e) => Some(e),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match &self.kind {
            NodeKind::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn is_element(&self) -> bool {
        matches!(self.kind, NodeKind::Element(_))
    }
}

/// Arena-backed DOM document.
#[derive(Debug, Clone)]
pub struct Document {
    nodes: Vec<Node>,
    /// Incremented whenever the tree mutates (useful for caches/observers).
    pub mutation_version: u64,
}

impl Default for Document {
    fn default() -> Self {
        Self::new()
    }
}

impl Document {
    /// Create an empty document with only the root `Document` node (`NodeId(0)`).
    pub fn new() -> Self {
        Self {
            nodes: vec![Node {
                id: NodeId::DOCUMENT,
                kind: NodeKind::Document,
                parent: None,
                first_child: None,
                last_child: None,
                prev_sibling: None,
                next_sibling: None,
            }],
            mutation_version: 0,
        }
    }

    /// Number of allocated nodes in the arena (including detached nodes).
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.len() <= 1
    }

    /// Root document node (`NodeId(0)`).
    pub const fn root(&self) -> NodeId {
        NodeId::DOCUMENT
    }

    #[inline]
    pub fn get(&self, id: NodeId) -> Option<&Node> {
        self.nodes.get(id.index())
    }

    #[inline]
    pub fn get_mut(&mut self, id: NodeId) -> Option<&mut Node> {
        self.nodes.get_mut(id.index())
    }

    #[inline]
    pub fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id.index()]
    }

    #[inline]
    pub fn node_mut(&mut self, id: NodeId) -> &mut Node {
        &mut self.nodes[id.index()]
    }

    fn alloc(&mut self, kind: NodeKind) -> NodeId {
        let id = NodeId(self.nodes.len() as u32);
        self.nodes.push(Node {
            id,
            kind,
            parent: None,
            first_child: None,
            last_child: None,
            prev_sibling: None,
            next_sibling: None,
        });
        id
    }

    pub fn create_element(&mut self, tag: &str) -> NodeId {
        self.create_element_ns(tag, Namespace::Html, Vec::new())
    }

    pub fn create_element_ns(
        &mut self,
        tag: &str,
        namespace: Namespace,
        attrs: Vec<Attr>,
    ) -> NodeId {
        let tag = if namespace == Namespace::Html {
            tag.to_ascii_lowercase()
        } else {
            tag.to_owned()
        };
        self.alloc(NodeKind::Element(ElementData {
            tag,
            namespace,
            attrs,
        }))
    }

    pub fn create_text(&mut self, text: impl Into<String>) -> NodeId {
        self.alloc(NodeKind::Text(text.into()))
    }

    pub fn create_comment(&mut self, text: impl Into<String>) -> NodeId {
        self.alloc(NodeKind::Comment(text.into()))
    }

    pub fn create_doctype(
        &mut self,
        name: impl Into<String>,
        public_id: impl Into<String>,
        system_id: impl Into<String>,
    ) -> NodeId {
        self.alloc(NodeKind::DocumentType {
            name: name.into(),
            public_id: public_id.into(),
            system_id: system_id.into(),
        })
    }

    pub fn create_fragment(&mut self) -> NodeId {
        self.alloc(NodeKind::DocumentFragment)
    }

    /// Detach `node` from its current parent and siblings, if any.
    pub fn detach(&mut self, node: NodeId) {
        let Some(parent) = self.nodes[node.index()].parent else {
            return;
        };
        let prev = self.nodes[node.index()].prev_sibling;
        let next = self.nodes[node.index()].next_sibling;

        match prev {
            Some(p) => self.nodes[p.index()].next_sibling = next,
            None => self.nodes[parent.index()].first_child = next,
        }
        match next {
            Some(n) => self.nodes[n.index()].prev_sibling = prev,
            None => self.nodes[parent.index()].last_child = prev,
        }

        let n = &mut self.nodes[node.index()];
        n.parent = None;
        n.prev_sibling = None;
        n.next_sibling = None;
        self.mutation_version += 1;
    }

    /// True if `ancestor` is `target` or an ancestor of `target`.
    pub fn contains(&self, ancestor: NodeId, target: NodeId) -> bool {
        let mut cur = Some(target);
        while let Some(id) = cur {
            if id == ancestor {
                return true;
            }
            cur = self.nodes[id.index()].parent;
        }
        false
    }

    /// True if `node` is connected to the root `Document`.
    pub fn is_connected(&self, node: NodeId) -> bool {
        self.contains(NodeId::DOCUMENT, node)
    }

    /// Append `child` (or all children of a `DocumentFragment`) to `parent`.
    pub fn append_child(&mut self, parent: NodeId, child: NodeId) -> bool {
        if parent == child || self.contains(child, parent) {
            return false;
        }
        if matches!(self.nodes[child.index()].kind, NodeKind::DocumentFragment) {
            let kids = self.children(child);
            for k in kids {
                self.append_child(parent, k);
            }
            return true;
        }
        self.detach(child);

        let last = self.nodes[parent.index()].last_child;
        match last {
            Some(l) => {
                self.nodes[l.index()].next_sibling = Some(child);
                self.nodes[child.index()].prev_sibling = Some(l);
            }
            None => {
                self.nodes[parent.index()].first_child = Some(child);
            }
        }
        self.nodes[parent.index()].last_child = Some(child);
        self.nodes[child.index()].parent = Some(parent);
        self.nodes[child.index()].next_sibling = None;
        self.mutation_version += 1;
        true
    }

    /// Insert `new_child` (or a `DocumentFragment`'s children) before `ref_child`
    /// inside `parent`. If `ref_child` is `None`, appends to `parent`.
    pub fn insert_before(
        &mut self,
        parent: NodeId,
        new_child: NodeId,
        ref_child: Option<NodeId>,
    ) -> bool {
        let Some(ref_id) = ref_child else {
            return self.append_child(parent, new_child);
        };
        if self.nodes[ref_id.index()].parent != Some(parent) {
            return false;
        }
        if parent == new_child || self.contains(new_child, parent) {
            return false;
        }
        if new_child == ref_id {
            return true;
        }
        if matches!(
            self.nodes[new_child.index()].kind,
            NodeKind::DocumentFragment
        ) {
            let kids = self.children(new_child);
            for k in kids {
                self.insert_before(parent, k, Some(ref_id));
            }
            return true;
        }
        self.detach(new_child);

        let prev = self.nodes[ref_id.index()].prev_sibling;
        match prev {
            Some(p) => {
                self.nodes[p.index()].next_sibling = Some(new_child);
                self.nodes[new_child.index()].prev_sibling = Some(p);
            }
            None => {
                self.nodes[parent.index()].first_child = Some(new_child);
                self.nodes[new_child.index()].prev_sibling = None;
            }
        }
        self.nodes[new_child.index()].next_sibling = Some(ref_id);
        self.nodes[new_child.index()].parent = Some(parent);
        self.nodes[ref_id.index()].prev_sibling = Some(new_child);
        self.mutation_version += 1;
        true
    }

    /// Remove `child` from `parent`. Returns `true` if `child` was a direct child.
    pub fn remove_child(&mut self, parent: NodeId, child: NodeId) -> bool {
        if self.nodes[child.index()].parent != Some(parent) {
            return false;
        }
        self.detach(child);
        true
    }

    /// Replace `old_child` in `parent` with `new_child`.
    pub fn replace_child(&mut self, parent: NodeId, new_child: NodeId, old_child: NodeId) -> bool {
        if self.nodes[old_child.index()].parent != Some(parent) {
            return false;
        }
        if new_child == old_child {
            return true;
        }
        if !self.insert_before(parent, new_child, Some(old_child)) {
            return false;
        }
        self.detach(old_child);
        true
    }

    /// Remove all children of `parent`.
    pub fn clear_children(&mut self, parent: NodeId) {
        let kids = self.children(parent);
        for k in kids {
            self.detach(k);
        }
    }

    /// Clone a node (and recursively its subtree if `deep` is `true`).
    pub fn clone_node(&mut self, id: NodeId, deep: bool) -> NodeId {
        let kind = self.nodes[id.index()].kind.clone();
        let copy = self.alloc(kind);
        if deep {
            let kids = self.children(id);
            for k in kids {
                let k_copy = self.clone_node(k, true);
                self.append_child(copy, k_copy);
            }
        }
        copy
    }

    /// Direct children of `parent` in tree order.
    pub fn children(&self, parent: NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut cur = self.nodes[parent.index()].first_child;
        while let Some(id) = cur {
            out.push(id);
            cur = self.nodes[id.index()].next_sibling;
        }
        out
    }

    /// Direct element children of `parent` in tree order.
    pub fn element_children(&self, parent: NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut cur = self.nodes[parent.index()].first_child;
        while let Some(id) = cur {
            if self.nodes[id.index()].is_element() {
                out.push(id);
            }
            cur = self.nodes[id.index()].next_sibling;
        }
        out
    }

    pub fn first_element_child(&self, parent: NodeId) -> Option<NodeId> {
        let mut cur = self.nodes[parent.index()].first_child;
        while let Some(id) = cur {
            if self.nodes[id.index()].is_element() {
                return Some(id);
            }
            cur = self.nodes[id.index()].next_sibling;
        }
        None
    }

    pub fn last_element_child(&self, parent: NodeId) -> Option<NodeId> {
        let mut cur = self.nodes[parent.index()].last_child;
        while let Some(id) = cur {
            if self.nodes[id.index()].is_element() {
                return Some(id);
            }
            cur = self.nodes[id.index()].prev_sibling;
        }
        None
    }

    pub fn next_element_sibling(&self, node: NodeId) -> Option<NodeId> {
        let mut cur = self.nodes[node.index()].next_sibling;
        while let Some(id) = cur {
            if self.nodes[id.index()].is_element() {
                return Some(id);
            }
            cur = self.nodes[id.index()].next_sibling;
        }
        None
    }

    pub fn prev_element_sibling(&self, node: NodeId) -> Option<NodeId> {
        let mut cur = self.nodes[node.index()].prev_sibling;
        while let Some(id) = cur {
            if self.nodes[id.index()].is_element() {
                return Some(id);
            }
            cur = self.nodes[id.index()].prev_sibling;
        }
        None
    }

    /// Pre-order traversal of all descendants of `root` (excluding `root` itself).
    pub fn descendants(&self, root: NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut stack = Vec::new();
        let mut cur = self.nodes[root.index()].last_child;
        while let Some(id) = cur {
            stack.push(id);
            cur = self.nodes[id.index()].prev_sibling;
        }
        while let Some(id) = stack.pop() {
            out.push(id);
            let mut c = self.nodes[id.index()].last_child;
            while let Some(cid) = c {
                stack.push(cid);
                c = self.nodes[cid.index()].prev_sibling;
            }
        }
        out
    }

    /// `document.documentElement` (`<html>`).
    pub fn document_element(&self) -> Option<NodeId> {
        self.first_element_child(NodeId::DOCUMENT)
    }

    /// `document.head` (`<head>`).
    pub fn head(&self) -> Option<NodeId> {
        let html = self.document_element()?;
        self.element_children(html)
            .into_iter()
            .find(|&id| self.tag_name(id) == Some("head"))
    }

    /// `document.body` (`<body>` or `<frameset>`).
    pub fn body(&self) -> Option<NodeId> {
        let html = self.document_element()?;
        self.element_children(html)
            .into_iter()
            .find(|&id| matches!(self.tag_name(id), Some("body" | "frameset")))
    }

    /// `document.title` (collapsed whitespace text of the first `<title>`).
    pub fn title(&self) -> String {
        let title_el = self
            .descendants(NodeId::DOCUMENT)
            .into_iter()
            .find(|&id| self.tag_name(id) == Some("title"));
        match title_el {
            Some(id) => self
                .text_content(id)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
            None => String::new(),
        }
    }

    /// Set `document.title`. Creates `<title>` inside `<head>` if absent.
    pub fn set_title(&mut self, title: &str) {
        if let Some(el) = self
            .descendants(NodeId::DOCUMENT)
            .into_iter()
            .find(|&id| self.tag_name(id) == Some("title"))
        {
            self.set_text_content(el, title);
            return;
        }
        if let Some(head) = self.head() {
            let t = self.create_element("title");
            let txt = self.create_text(title);
            self.append_child(t, txt);
            self.append_child(head, t);
        }
    }

    pub fn tag_name(&self, id: NodeId) -> Option<&str> {
        self.nodes[id.index()].as_element().map(|e| e.tag.as_str())
    }

    pub fn get_attribute(&self, id: NodeId, name: &str) -> Option<&str> {
        self.nodes[id.index()]
            .as_element()
            .and_then(|e| e.get_attr(name))
    }

    pub fn set_attribute(&mut self, id: NodeId, name: &str, value: impl Into<String>) -> bool {
        if let Some(e) = self.nodes[id.index()].as_element_mut() {
            e.set_attr(name, value);
            self.mutation_version += 1;
            true
        } else {
            false
        }
    }

    pub fn remove_attribute(&mut self, id: NodeId, name: &str) -> bool {
        if let Some(e) = self.nodes[id.index()].as_element_mut() {
            let removed = e.remove_attr(name);
            if removed {
                self.mutation_version += 1;
            }
            removed
        } else {
            false
        }
    }

    pub fn has_attribute(&self, id: NodeId, name: &str) -> bool {
        self.nodes[id.index()]
            .as_element()
            .is_some_and(|e| e.has_attr(name))
    }

    /// Concatenation of all descendant text nodes (standard `Node.textContent`).
    pub fn text_content(&self, id: NodeId) -> String {
        match &self.nodes[id.index()].kind {
            NodeKind::Text(s) | NodeKind::Comment(s) => s.clone(),
            NodeKind::Document | NodeKind::DocumentType { .. } => String::new(),
            NodeKind::Element(_) | NodeKind::DocumentFragment => {
                let mut out = String::new();
                for desc in self.descendants(id) {
                    if let NodeKind::Text(s) = &self.nodes[desc.index()].kind {
                        out.push_str(s);
                    }
                }
                out
            }
        }
    }

    /// Replace all children of `id` with a single text node (or empty if `text` is empty).
    pub fn set_text_content(&mut self, id: NodeId, text: &str) {
        match &mut self.nodes[id.index()].kind {
            NodeKind::Text(s) | NodeKind::Comment(s) => {
                s.clear();
                s.push_str(text);
                self.mutation_version += 1;
            }
            NodeKind::Element(_) | NodeKind::DocumentFragment => {
                self.clear_children(id);
                if !text.is_empty() {
                    let t = self.create_text(text);
                    self.append_child(id, t);
                }
            }
            NodeKind::Document | NodeKind::DocumentType { .. } => {}
        }
    }

    /// Append text to an existing text node (used by html5ever coalescing).
    pub fn append_text_data(&mut self, id: NodeId, extra: &str) {
        if let NodeKind::Text(s) = &mut self.nodes[id.index()].kind {
            s.push_str(extra);
            self.mutation_version += 1;
        }
    }

    /// `document.getElementById(id)` — first element in tree order with matching `id`.
    pub fn get_element_by_id(&self, target_id: &str) -> Option<NodeId> {
        if target_id.is_empty() {
            return None;
        }
        self.descendants(NodeId::DOCUMENT).into_iter().find(|&id| {
            self.nodes[id.index()]
                .as_element()
                .and_then(ElementData::id)
                == Some(target_id)
        })
    }

    /// `root.getElementsByTagName(tag)` (`"*"` matches all elements).
    pub fn get_elements_by_tag_name(&self, root: NodeId, tag: &str) -> Vec<NodeId> {
        let all = tag == "*";
        let lower = tag.to_ascii_lowercase();
        self.descendants(root)
            .into_iter()
            .filter(|&id| {
                self.nodes[id.index()]
                    .as_element()
                    .is_some_and(|e| all || e.tag == lower)
            })
            .collect()
    }

    /// `root.getElementsByClassName(classNames)` (whitespace-separated list, all must match).
    pub fn get_elements_by_class_name(&self, root: NodeId, names: &str) -> Vec<NodeId> {
        let wanted: Vec<&str> = names.split_ascii_whitespace().collect();
        if wanted.is_empty() {
            return Vec::new();
        }
        self.descendants(root)
            .into_iter()
            .filter(|&id| {
                self.nodes[id.index()]
                    .as_element()
                    .is_some_and(|e| wanted.iter().all(|c| e.has_class(c)))
            })
            .collect()
    }
}
