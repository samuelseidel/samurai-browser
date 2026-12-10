//! CSS selector parser and matcher over [`Document`].
//!
//! Supports selector lists (`,`), type/universal selectors, `#id`, `.class`,
//! attribute selectors (`[a]`, `=`, `~=`, `|=`, `^=`, `$=`, `*=`, with `i`/`s`
//! flags), combinators (` `, `>`, `+`, `~`), and common pseudo-classes
//! (`:first-child`, `:last-child`, `:only-child`, `:nth-child`, `:nth-last-child`,
//! `:first-of-type`, `:last-of-type`, `:empty`, `:root`, `:not(...)`, `:is(...)`,
//! `:where(...)`, `:checked`, `:disabled`, `:enabled`, `:any-link`, `:link`).

use std::fmt;

use crate::document::{Document, ElementData, NodeId, NodeKind};

/// Invalid CSS selector syntax error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectorError(pub String);

impl fmt::Display for SelectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid selector: {}", self.0)
    }
}

impl std::error::Error for SelectorError {}

#[derive(Debug, Clone)]
pub struct SelectorList(Vec<ComplexSelector>);

#[derive(Debug, Clone)]
struct ComplexSelector {
    /// First compound selector, followed by `(combinator, next_compound)` in
    /// left-to-right document order.
    head: CompoundSelector,
    tail: Vec<(Combinator, CompoundSelector)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Combinator {
    Descendant,
    Child,
    NextSibling,
    SubsequentSibling,
}

#[derive(Debug, Clone, Default)]
struct CompoundSelector {
    tag: Option<String>, // None = any / universal
    parts: Vec<SimpleSelector>,
}

#[derive(Debug, Clone)]
enum SimpleSelector {
    Id(String),
    Class(String),
    Attr {
        name: String,
        op: Option<AttrOp>,
        value: String,
        case_insensitive: bool,
    },
    Pseudo(PseudoClass),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttrOp {
    Exact,     // =
    Word,      // ~=
    DashMatch, // |=
    Prefix,    // ^=
    Suffix,    // $=
    Substring, // *=
}

#[derive(Debug, Clone)]
enum PseudoClass {
    Root,
    Empty,
    FirstChild,
    LastChild,
    OnlyChild,
    FirstOfType,
    LastOfType,
    OnlyOfType,
    NthChild(i32, i32),
    NthLastChild(i32, i32),
    Checked,
    Disabled,
    Enabled,
    AnyLink,
    Not(SelectorList),
    Is(SelectorList),
}

impl SelectorList {
    pub fn parse(input: &str) -> Result<Self, SelectorError> {
        let mut p = Parser::new(input);
        let list = p.parse_selector_list(false)?;
        p.skip_ws();
        if !p.is_eof() {
            return Err(SelectorError(format!(
                "unexpected trailing token at {:?}",
                p.rest()
            )));
        }
        Ok(list)
    }

    pub fn matches(&self, doc: &Document, node: NodeId) -> bool {
        if !doc.node(node).is_element() {
            return false;
        }
        self.0.iter().any(|sel| matches_complex(doc, node, sel))
    }
}

impl Document {
    /// True if element `node` matches `selector`.
    pub fn matches_selector(&self, node: NodeId, selector: &str) -> Result<bool, SelectorError> {
        let parsed = SelectorList::parse(selector)?;
        Ok(parsed.matches(self, node))
    }

    /// `root.querySelector(selector)` — first matching descendant element.
    pub fn query_selector(
        &self,
        root: NodeId,
        selector: &str,
    ) -> Result<Option<NodeId>, SelectorError> {
        let parsed = SelectorList::parse(selector)?;
        for id in self.descendants(root) {
            if parsed.matches(self, id) {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }

    /// `root.querySelectorAll(selector)` — all matching descendant elements in tree order.
    pub fn query_selector_all(
        &self,
        root: NodeId,
        selector: &str,
    ) -> Result<Vec<NodeId>, SelectorError> {
        let parsed = SelectorList::parse(selector)?;
        let mut out = Vec::new();
        for id in self.descendants(root) {
            if parsed.matches(self, id) {
                out.push(id);
            }
        }
        Ok(out)
    }

    /// `node.closest(selector)` — nearest matching ancestor (including `node` itself).
    pub fn closest(&self, node: NodeId, selector: &str) -> Result<Option<NodeId>, SelectorError> {
        let parsed = SelectorList::parse(selector)?;
        let mut cur = Some(node);
        while let Some(id) = cur {
            if parsed.matches(self, id) {
                return Ok(Some(id));
            }
            cur = self.node(id).parent;
        }
        Ok(None)
    }
}

// ---- Matcher ----

fn matches_complex(doc: &Document, node: NodeId, sel: &ComplexSelector) -> bool {
    // Match right-to-left: the rightmost compound must match `node`.
    if sel.tail.is_empty() {
        return matches_compound(doc, node, &sel.head);
    }
    let last_idx = sel.tail.len() - 1;
    if !matches_compound(doc, node, &sel.tail[last_idx].1) {
        return false;
    }
    match_prefix(doc, node, sel, last_idx)
}

fn match_prefix(doc: &Document, node: NodeId, sel: &ComplexSelector, tail_idx: usize) -> bool {
    let combinator = sel.tail[tail_idx].0;
    let prev_compound = if tail_idx == 0 {
        &sel.head
    } else {
        &sel.tail[tail_idx - 1].1
    };

    match combinator {
        Combinator::Child => {
            let Some(parent) = doc.node(node).parent else {
                return false;
            };
            if !matches_compound(doc, parent, prev_compound) {
                return false;
            }
            tail_idx == 0 || match_prefix(doc, parent, sel, tail_idx - 1)
        }
        Combinator::Descendant => {
            let mut cur = doc.node(node).parent;
            while let Some(anc) = cur {
                if matches_compound(doc, anc, prev_compound)
                    && (tail_idx == 0 || match_prefix(doc, anc, sel, tail_idx - 1))
                {
                    return true;
                }
                cur = doc.node(anc).parent;
            }
            false
        }
        Combinator::NextSibling => {
            let Some(prev) = doc.prev_element_sibling(node) else {
                return false;
            };
            if !matches_compound(doc, prev, prev_compound) {
                return false;
            }
            tail_idx == 0 || match_prefix(doc, prev, sel, tail_idx - 1)
        }
        Combinator::SubsequentSibling => {
            let mut cur = doc.prev_element_sibling(node);
            while let Some(sib) = cur {
                if matches_compound(doc, sib, prev_compound)
                    && (tail_idx == 0 || match_prefix(doc, sib, sel, tail_idx - 1))
                {
                    return true;
                }
                cur = doc.prev_element_sibling(sib);
            }
            false
        }
    }
}

fn matches_compound(doc: &Document, node: NodeId, comp: &CompoundSelector) -> bool {
    let Some(el) = doc.node(node).as_element() else {
        return false;
    };
    if let Some(tag) = &comp.tag
        && !el.tag.eq_ignore_ascii_case(tag)
    {
        return false;
    }
    comp.parts.iter().all(|p| matches_simple(doc, node, el, p))
}

fn matches_simple(doc: &Document, node: NodeId, el: &ElementData, part: &SimpleSelector) -> bool {
    match part {
        SimpleSelector::Id(id) => el.id() == Some(id.as_str()),
        SimpleSelector::Class(cls) => el.has_class(cls),
        SimpleSelector::Attr {
            name,
            op,
            value,
            case_insensitive,
        } => {
            let Some(actual) = el.get_attr(name) else {
                return false;
            };
            let Some(op) = op else {
                return true;
            };
            let (a, v);
            let (actual_s, val_s) = if *case_insensitive {
                a = actual.to_ascii_lowercase();
                v = value.to_ascii_lowercase();
                (a.as_str(), v.as_str())
            } else {
                (actual, value.as_str())
            };
            match op {
                AttrOp::Exact => actual_s == val_s,
                AttrOp::Word => {
                    !val_s.is_empty() && actual_s.split_ascii_whitespace().any(|w| w == val_s)
                }
                AttrOp::DashMatch => {
                    actual_s == val_s
                        || (actual_s.starts_with(val_s)
                            && actual_s.as_bytes().get(val_s.len()) == Some(&b'-'))
                }
                AttrOp::Prefix => !val_s.is_empty() && actual_s.starts_with(val_s),
                AttrOp::Suffix => !val_s.is_empty() && actual_s.ends_with(val_s),
                AttrOp::Substring => !val_s.is_empty() && actual_s.contains(val_s),
            }
        }
        SimpleSelector::Pseudo(pseudo) => matches_pseudo(doc, node, el, pseudo),
    }
}

fn matches_pseudo(doc: &Document, node: NodeId, el: &ElementData, pseudo: &PseudoClass) -> bool {
    match pseudo {
        PseudoClass::Root => doc.node(node).parent == Some(NodeId::DOCUMENT),
        PseudoClass::Empty => doc.children(node).iter().all(|&c| match &doc.node(c).kind {
            NodeKind::Comment(_) => true,
            NodeKind::Text(t) => t.is_empty(),
            _ => false,
        }),
        PseudoClass::FirstChild => {
            doc.node(node).parent.is_some() && doc.prev_element_sibling(node).is_none()
        }
        PseudoClass::LastChild => {
            doc.node(node).parent.is_some() && doc.next_element_sibling(node).is_none()
        }
        PseudoClass::OnlyChild => {
            doc.node(node).parent.is_some()
                && doc.prev_element_sibling(node).is_none()
                && doc.next_element_sibling(node).is_none()
        }
        PseudoClass::FirstOfType => element_type_index(doc, node, &el.tag).0 == 1,
        PseudoClass::LastOfType => {
            let (idx, total) = element_type_index(doc, node, &el.tag);
            idx > 0 && idx == total
        }
        PseudoClass::OnlyOfType => {
            let (idx, total) = element_type_index(doc, node, &el.tag);
            idx == 1 && total == 1
        }
        PseudoClass::NthChild(a, b) => {
            let idx = element_child_index(doc, node);
            idx > 0 && matches_an_plus_b(idx, *a, *b)
        }
        PseudoClass::NthLastChild(a, b) => {
            let Some(parent) = doc.node(node).parent else {
                return false;
            };
            let sibs = doc.element_children(parent);
            let Some(pos) = sibs.iter().position(|&id| id == node) else {
                return false;
            };
            let from_end = (sibs.len() - pos) as i32;
            matches_an_plus_b(from_end, *a, *b)
        }
        PseudoClass::Checked => el.has_attr("checked") || el.has_attr("selected"),
        PseudoClass::Disabled => el.has_attr("disabled"),
        PseudoClass::Enabled => {
            matches!(
                el.tag.as_str(),
                "button" | "input" | "select" | "textarea" | "optgroup" | "option" | "fieldset"
            ) && !el.has_attr("disabled")
        }
        PseudoClass::AnyLink => matches!(el.tag.as_str(), "a" | "area") && el.has_attr("href"),
        PseudoClass::Not(list) => !list.matches(doc, node),
        PseudoClass::Is(list) => list.matches(doc, node),
    }
}

fn element_child_index(doc: &Document, node: NodeId) -> i32 {
    let Some(parent) = doc.node(node).parent else {
        return 0;
    };
    doc.element_children(parent)
        .iter()
        .position(|&id| id == node)
        .map_or(0, |p| (p + 1) as i32)
}

fn element_type_index(doc: &Document, node: NodeId, tag: &str) -> (i32, i32) {
    let Some(parent) = doc.node(node).parent else {
        return (0, 0);
    };
    let same: Vec<NodeId> = doc
        .element_children(parent)
        .into_iter()
        .filter(|&id| doc.tag_name(id) == Some(tag))
        .collect();
    let idx = same
        .iter()
        .position(|&id| id == node)
        .map_or(0, |p| (p + 1) as i32);
    (idx, same.len() as i32)
}

fn matches_an_plus_b(index: i32, a: i32, b: i32) -> bool {
    if a == 0 {
        return index == b;
    }
    let diff = index - b;
    if diff == 0 {
        return true;
    }
    diff % a == 0 && (diff / a) >= 0
}

// ---- Recursive-descent parser ----

struct Parser<'a> {
    s: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self { s, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.s[self.pos..]
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.s.len()
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn next_char(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn skip_ws(&mut self) -> bool {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_whitespace() {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
        self.pos > start
    }

    fn parse_selector_list(&mut self, stop_at_paren: bool) -> Result<SelectorList, SelectorError> {
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            items.push(self.parse_complex()?);
            self.skip_ws();
            if self.peek() == Some(',') {
                self.next_char();
            } else {
                let _ = stop_at_paren;
                break;
            }
        }
        if items.is_empty() {
            return Err(SelectorError("empty selector list".into()));
        }
        Ok(SelectorList(items))
    }

    fn parse_complex(&mut self) -> Result<ComplexSelector, SelectorError> {
        let head = self.parse_compound()?;
        let mut tail = Vec::new();
        loop {
            let had_ws = self.skip_ws();
            let comb = match self.peek() {
                None | Some(',') | Some(')') => break,
                Some('>') => {
                    self.next_char();
                    self.skip_ws();
                    Combinator::Child
                }
                Some('+') => {
                    self.next_char();
                    self.skip_ws();
                    Combinator::NextSibling
                }
                Some('~') => {
                    self.next_char();
                    self.skip_ws();
                    Combinator::SubsequentSibling
                }
                Some(_) if had_ws => Combinator::Descendant,
                Some(c) => {
                    return Err(SelectorError(format!(
                        "unexpected character {c:?} in selector"
                    )));
                }
            };
            let next = self.parse_compound()?;
            tail.push((comb, next));
        }
        Ok(ComplexSelector { head, tail })
    }

    fn parse_compound(&mut self) -> Result<CompoundSelector, SelectorError> {
        let mut comp = CompoundSelector::default();
        let mut parsed_any = false;

        if self.peek() == Some('*') {
            self.next_char();
            parsed_any = true;
        } else if self.peek().is_some_and(is_ident_start) {
            let ident = self.parse_ident()?;
            comp.tag = Some(ident);
            parsed_any = true;
        }

        while let Some(c) = self.peek() {
            match c {
                '#' => {
                    self.next_char();
                    let id = self.parse_ident()?;
                    comp.parts.push(SimpleSelector::Id(id));
                    parsed_any = true;
                }
                '.' => {
                    self.next_char();
                    let cls = self.parse_ident()?;
                    comp.parts.push(SimpleSelector::Class(cls));
                    parsed_any = true;
                }
                '[' => {
                    comp.parts.push(self.parse_attr()?);
                    parsed_any = true;
                }
                ':' => {
                    self.next_char();
                    // Treat `::before` / pseudo-elements gracefully as non-matching or skip?
                    // Standard querySelector never matches pseudo-elements, return syntax error only if empty.
                    if self.peek() == Some(':') {
                        self.next_char();
                        let _ = self.parse_ident()?;
                        // A pseudo-element never matches any DOM element.
                        comp.parts
                            .push(SimpleSelector::Pseudo(PseudoClass::Not(SelectorList(
                                vec![ComplexSelector {
                                    head: CompoundSelector::default(),
                                    tail: Vec::new(),
                                }],
                            ))));
                        parsed_any = true;
                    } else {
                        comp.parts
                            .push(SimpleSelector::Pseudo(self.parse_pseudo()?));
                        parsed_any = true;
                    }
                }
                _ => break,
            }
        }

        if !parsed_any {
            return Err(SelectorError(format!(
                "expected selector at {:?}",
                self.rest()
            )));
        }
        Ok(comp)
    }

    fn parse_attr(&mut self) -> Result<SimpleSelector, SelectorError> {
        assert_eq!(self.next_char(), Some('['));
        self.skip_ws();
        let name = self.parse_ident()?;
        self.skip_ws();
        if self.peek() == Some(']') {
            self.next_char();
            return Ok(SimpleSelector::Attr {
                name,
                op: None,
                value: String::new(),
                case_insensitive: false,
            });
        }
        let op = match self.next_char() {
            Some('=') => AttrOp::Exact,
            Some('~') if self.next_char() == Some('=') => AttrOp::Word,
            Some('|') if self.next_char() == Some('=') => AttrOp::DashMatch,
            Some('^') if self.next_char() == Some('=') => AttrOp::Prefix,
            Some('$') if self.next_char() == Some('=') => AttrOp::Suffix,
            Some('*') if self.next_char() == Some('=') => AttrOp::Substring,
            _ => return Err(SelectorError("invalid attribute operator".into())),
        };
        self.skip_ws();
        let value = match self.peek() {
            Some('"' | '\'') => self.parse_string()?,
            _ => self.parse_ident()?,
        };
        self.skip_ws();
        let mut case_insensitive = false;
        if let Some(flag @ ('i' | 'I' | 's' | 'S')) = self.peek() {
            self.next_char();
            case_insensitive = matches!(flag, 'i' | 'I');
            self.skip_ws();
        }
        if self.next_char() != Some(']') {
            return Err(SelectorError("expected ']' in attribute selector".into()));
        }
        Ok(SimpleSelector::Attr {
            name,
            op: Some(op),
            value,
            case_insensitive,
        })
    }

    fn parse_pseudo(&mut self) -> Result<PseudoClass, SelectorError> {
        let name = self.parse_ident()?.to_ascii_lowercase();
        match name.as_str() {
            "root" => Ok(PseudoClass::Root),
            "empty" => Ok(PseudoClass::Empty),
            "first-child" => Ok(PseudoClass::FirstChild),
            "last-child" => Ok(PseudoClass::LastChild),
            "only-child" => Ok(PseudoClass::OnlyChild),
            "first-of-type" => Ok(PseudoClass::FirstOfType),
            "last-of-type" => Ok(PseudoClass::LastOfType),
            "only-of-type" => Ok(PseudoClass::OnlyOfType),
            "checked" => Ok(PseudoClass::Checked),
            "disabled" => Ok(PseudoClass::Disabled),
            "enabled" => Ok(PseudoClass::Enabled),
            "any-link" | "link" => Ok(PseudoClass::AnyLink),
            "not" | "is" | "where" => {
                if self.next_char() != Some('(') {
                    return Err(SelectorError(format!("expected '(' after :{name}")));
                }
                let inner = self.parse_selector_list(true)?;
                self.skip_ws();
                if self.next_char() != Some(')') {
                    return Err(SelectorError(format!("expected ')' to close :{name}")));
                }
                if name == "not" {
                    Ok(PseudoClass::Not(inner))
                } else {
                    Ok(PseudoClass::Is(inner))
                }
            }
            "nth-child" | "nth-last-child" => {
                if self.next_char() != Some('(') {
                    return Err(SelectorError(format!("expected '(' after :{name}")));
                }
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if c == ')' {
                        break;
                    }
                    self.next_char();
                }
                let expr = self.s[start..self.pos].trim();
                if self.next_char() != Some(')') {
                    return Err(SelectorError(format!("expected ')' to close :{name}")));
                }
                let (a, b) = parse_an_plus_b(expr)?;
                if name == "nth-child" {
                    Ok(PseudoClass::NthChild(a, b))
                } else {
                    Ok(PseudoClass::NthLastChild(a, b))
                }
            }
            // Common dynamic pseudo-classes (`:hover`, `:focus`, `:visited`, etc.)
            // never match in a non-interactive snapshot; accept syntax cleanly.
            "hover" | "focus" | "active" | "visited" | "focus-within" | "focus-visible"
            | "target" | "placeholder-shown" => {
                Ok(PseudoClass::Not(SelectorList(vec![ComplexSelector {
                    head: CompoundSelector::default(),
                    tail: Vec::new(),
                }])))
            }
            other => Err(SelectorError(format!("unsupported pseudo-class :{other}"))),
        }
    }

    fn parse_ident(&mut self) -> Result<String, SelectorError> {
        let mut out = String::new();
        while let Some(c) = self.peek() {
            if c == '\\' {
                self.next_char();
                if let Some(esc) = self.next_char() {
                    out.push(esc);
                }
            } else if is_ident_char(c) {
                self.next_char();
                out.push(c);
            } else {
                break;
            }
        }
        if out.is_empty() {
            return Err(SelectorError(format!(
                "expected identifier at {:?}",
                self.rest()
            )));
        }
        Ok(out)
    }

    fn parse_string(&mut self) -> Result<String, SelectorError> {
        let quote = self
            .next_char()
            .ok_or_else(|| SelectorError("unterminated string".into()))?;
        let mut out = String::new();
        while let Some(c) = self.next_char() {
            if c == quote {
                return Ok(out);
            }
            if c == '\\'
                && let Some(esc) = self.next_char()
            {
                out.push(esc);
                continue;
            }
            out.push(c);
        }
        Err(SelectorError("unterminated string literal".into()))
    }
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == '-' || !c.is_ascii()
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-' || !c.is_ascii()
}

fn parse_an_plus_b(expr: &str) -> Result<(i32, i32), SelectorError> {
    let s: String = expr
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    if s == "odd" {
        return Ok((2, 1));
    }
    if s == "even" {
        return Ok((2, 0));
    }
    if let Ok(b) = s.parse::<i32>() {
        return Ok((0, b));
    }
    let Some((lhs, rhs)) = s.split_once('n') else {
        return Err(SelectorError(format!("invalid An+B expression: {expr:?}")));
    };
    let a = match lhs {
        "" | "+" => 1,
        "-" => -1,
        other => other
            .parse::<i32>()
            .map_err(|_| SelectorError(format!("invalid An+B coefficient: {expr:?}")))?,
    };
    let b = if rhs.is_empty() {
        0
    } else {
        rhs.parse::<i32>()
            .map_err(|_| SelectorError(format!("invalid An+B offset: {expr:?}")))?
    };
    Ok((a, b))
}
