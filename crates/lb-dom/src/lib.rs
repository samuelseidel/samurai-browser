//! Arena DOM: compact u32-indexed nodes, `html5ever` HTML5 tree sink, CSS
//! selector matching, HTML5 serialization, and visible text extraction.

pub mod document;
pub mod parser;
pub mod selector;
pub mod serialize;

pub use document::{Attr, Document, ElementData, Namespace, Node, NodeId, NodeKind};
pub use selector::{SelectorError, SelectorList};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_html5_and_serializes() {
        let doc = Document::parse_html(
            "<!DOCTYPE html><html><head><title>  Hello   World </title></head>\
             <body><div id=\"app\" class=\"hero main\"><p>Hi &amp; <b>bye</b></p><br></div></body></html>",
        );
        assert_eq!(doc.title(), "Hello World");
        let app = doc.get_element_by_id("app").unwrap();
        assert_eq!(doc.tag_name(app), Some("div"));
        assert_eq!(doc.get_attribute(app, "class"), Some("hero main"));
        assert_eq!(doc.text_content(app), "Hi & bye");
        let html = doc.to_html();
        assert!(html.starts_with("<!DOCTYPE html><html>"));
        assert!(html.contains("<p>Hi &amp; <b>bye</b></p><br>"));
        assert_eq!(doc.to_text().trim(), "Hello   World \nHi & bye".trim());
    }

    #[test]
    fn strips_script_and_style_in_to_text() {
        let doc = Document::parse_html(
            "<html><head><title>T</title><style>p{color:red}</style>\
             <script>if (a < b) { x('</p>'); }</script></head>\
             <body><!-- hidden --><p class=\"a\">Hello <b>world</b></p><p>Next</p></body></html>",
        );
        assert_eq!(doc.to_text(), "T\nHello world\nNext\n");
    }

    #[test]
    fn dom_mutations_and_fragment_splicing() {
        let mut doc = Document::parse_html("<html><body><ul id=\"list\"></ul></body></html>");
        let list = doc.get_element_by_id("list").unwrap();

        let frag = doc.create_fragment();
        for label in ["one", "two", "three"] {
            let li = doc.create_element("li");
            let txt = doc.create_text(label);
            doc.append_child(li, txt);
            doc.append_child(frag, li);
        }
        assert!(doc.append_child(list, frag));
        assert!(doc.children(frag).is_empty());
        assert_eq!(doc.element_children(list).len(), 3);
        assert_eq!(doc.text_content(list), "onetwothree");

        // insertBefore moves an existing child cleanly.
        let kids = doc.element_children(list);
        assert!(doc.insert_before(list, kids[2], Some(kids[0])));
        assert_eq!(doc.text_content(list), "threeonetwo");

        // removeChild detaches cleanly.
        assert!(doc.remove_child(list, kids[1]));
        assert_eq!(doc.text_content(list), "threeone");
        assert!(!doc.is_connected(kids[1]));
    }

    #[test]
    fn inner_html_fragment_parsing() {
        let mut doc = Document::parse_html("<html><body><div id=\"root\">old</div></body></html>");
        let root = doc.get_element_by_id("root").unwrap();
        doc.set_inner_html(
            root,
            "<span class=\"a\">hello</span><span class=\"b\">world</span>",
        );
        assert_eq!(
            doc.inner_html(root),
            "<span class=\"a\">hello</span><span class=\"b\">world</span>"
        );
        assert_eq!(doc.element_children(root).len(), 2);
        assert_eq!(doc.text_content(root), "helloworld");
    }

    #[test]
    fn css_selectors_wpt_subset() {
        let doc = Document::parse_html(
            r#"<!doctype html>
            <html><body>
              <main id="m" data-env="prod-eu">
                <ul class="items">
                  <li class="item active" data-id="1"><a href="https://example.test/1">First</a></li>
                  <li class="item" data-id="2"><a href="/2">Second</a></li>
                  <li class="item special" data-id="3"><a href="/3">Third</a></li>
                  <li class="item disabled" disabled><span>Fourth</span></li>
                </ul>
                <p id="after">Tail</p>
              </main>
            </body></html>"#,
        );

        let root = doc.root();
        assert_eq!(doc.query_selector_all(root, "li.item").unwrap().len(), 4);
        assert_eq!(
            doc.query_selector_all(root, "main#m > ul.items > li.active")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            doc.query_selector_all(root, "ul + p#after").unwrap().len(),
            1
        );
        assert_eq!(
            doc.query_selector_all(root, "li.active ~ li")
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            doc.query_selector_all(root, r#"[data-env|="prod"] a[href^="https://"]"#)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            doc.query_selector_all(root, "li:nth-child(odd)")
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            doc.query_selector_all(root, "li:not(.disabled)")
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            doc.query_selector_all(root, "li:first-child, li:last-child")
                .unwrap()
                .len(),
            2
        );

        let link = doc.query_selector(root, "a[href='/2']").unwrap().unwrap();
        let li = doc.closest(link, "li.item").unwrap().unwrap();
        assert_eq!(doc.get_attribute(li, "data-id"), Some("2"));
        assert!(doc.matches_selector(li, "li[data-id='2']").unwrap());
    }
}
