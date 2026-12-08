//! WHATWG HTML5 element classification tables for foreign-content breakout, void elements,
//! special elements, scope markers, and SVG/`MathML` integration points.

use super::html_attrs::{has_font_breakout_attr, has_html_annotation_xml_encoding};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ForeignNamespace {
    Svg,
    Math,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum IntegrationKind {
    None,
    Html,
    MathText,
}

/// Classifies a foreign-content element into `(is_inert, integration_kind)` per WHATWG HTML5
/// §13.2.6.5 and SVG 1.1/2 rendering rules.
///
/// In SVG, only graphics container elements (`<svg>`, `<g>`, `<a>`, `<switch>`) render child
/// `<text>` or `<foreignObject>` elements, and inside an enclosing `<text>` element only inline
/// text containers (`<tspan>`, `<textPath>`, `<a>`) are rendered. All other SVG elements (shapes,
/// paint/filter/metadata definitions, animations, and unknown elements) are marked inert so
/// nested `<text>` or `<foreignObject>` payloads cannot leak hidden text.
pub(super) fn classify_foreign_element(
    ns: ForeignNamespace,
    name: &str,
    tag_body: &str,
    in_svg_text: bool,
) -> (bool, IntegrationKind) {
    match ns {
        ForeignNamespace::Svg => match name {
            "foreignobject" => (in_svg_text, IntegrationKind::Html),
            "desc" | "title" => (true, IntegrationKind::Html),
            "tspan" | "textpath" => (!in_svg_text, IntegrationKind::None),
            "a" => (false, IntegrationKind::None),
            "svg" | "g" | "switch" | "text" => (in_svg_text, IntegrationKind::None),
            _ => (true, IntegrationKind::None),
        },
        ForeignNamespace::Math => match name {
            "annotation-xml" => {
                if has_html_annotation_xml_encoding(tag_body) {
                    (false, IntegrationKind::Html)
                } else {
                    (true, IntegrationKind::None)
                }
            }
            "mi" | "mo" | "mn" | "ms" | "mtext" => (false, IntegrationKind::MathText),
            "style" | "script" | "title" | "desc" | "defs" | "metadata" | "annotation" => {
                (true, IntegrationKind::None)
            }
            _ => (false, IntegrationKind::None),
        },
    }
}

/// WHATWG HTML5 §13.2.6.5 foreign-content HTML breakout start tag names (sorted for binary search).
const FOREIGN_BREAKOUT_TAGS: &[&str] = &[
    "b",
    "big",
    "blockquote",
    "body",
    "br",
    "center",
    "code",
    "dd",
    "div",
    "dl",
    "dt",
    "em",
    "embed",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "hr",
    "i",
    "img",
    "li",
    "listing",
    "menu",
    "meta",
    "nobr",
    "ol",
    "p",
    "pre",
    "ruby",
    "s",
    "small",
    "span",
    "strike",
    "strong",
    "sub",
    "sup",
    "table",
    "tt",
    "u",
    "ul",
    "var",
];

/// WHATWG HTML5 §13.1.2 void elements (sorted for binary search).
const HTML_VOID_ELEMENTS: &[&str] = &[
    "area", "base", "basefont", "bgsound", "br", "col", "embed", "hr", "img", "input", "keygen",
    "link", "meta", "param", "source", "track", "wbr",
];

/// WHATWG HTML5 §13.2.4.2 HTML-namespace scope markers (sorted for binary search).
const HTML_SCOPE_MARKERS: &[&str] = &[
    "applet", "caption", "html", "marquee", "object", "table", "td", "template", "th",
];

/// WHATWG HTML5 §13.2.6.4.7 start tags that implicitly close a `<p>` element in button scope
/// (sorted for binary search; `<xmp>` and `<plaintext>` are handled separately).
const HTML_P_CLOSING_START_TAGS: &[&str] = &[
    "address",
    "article",
    "aside",
    "blockquote",
    "center",
    "dd",
    "details",
    "dialog",
    "dir",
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
    "listing",
    "main",
    "menu",
    "nav",
    "ol",
    "p",
    "pre",
    "search",
    "section",
    "summary",
    "table",
    "ul",
];

/// WHATWG HTML5 §13.2.6.4.7–16 block/container end tags that match against an element in scope
/// (general, button, list-item, table, or select scope) rather than stopping at any special
/// element (sorted for binary search).
const HTML_SCOPED_BLOCK_END_TAGS: &[&str] = &[
    "address",
    "applet",
    "article",
    "aside",
    "blockquote",
    "button",
    "caption",
    "center",
    "dd",
    "details",
    "dialog",
    "dir",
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
    "li",
    "listing",
    "main",
    "marquee",
    "menu",
    "nav",
    "object",
    "ol",
    "p",
    "pre",
    "search",
    "section",
    "select",
    "summary",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "tr",
    "ul",
];

/// WHATWG HTML5 §13.2.4.2 "special" HTML elements (sorted for binary search).
const HTML_SPECIAL_ELEMENTS: &[&str] = &[
    "address",
    "applet",
    "area",
    "article",
    "aside",
    "base",
    "basefont",
    "bgsound",
    "blockquote",
    "body",
    "br",
    "button",
    "caption",
    "center",
    "col",
    "colgroup",
    "dd",
    "details",
    "dir",
    "div",
    "dl",
    "dt",
    "embed",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "frame",
    "frameset",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "header",
    "hgroup",
    "hr",
    "html",
    "iframe",
    "img",
    "input",
    "li",
    "link",
    "listing",
    "main",
    "marquee",
    "menu",
    "meta",
    "nav",
    "noembed",
    "noframes",
    "noscript",
    "object",
    "ol",
    "p",
    "param",
    "plaintext",
    "pre",
    "script",
    "search",
    "section",
    "select",
    "source",
    "style",
    "summary",
    "table",
    "tbody",
    "td",
    "template",
    "textarea",
    "tfoot",
    "th",
    "thead",
    "title",
    "tr",
    "track",
    "ul",
    "wbr",
    "xmp",
];

pub(super) fn is_foreign_breakout_start_tag(name: &str, tag_body: &str) -> bool {
    FOREIGN_BREAKOUT_TAGS.binary_search(&name).is_ok()
        || (name == "font" && has_font_breakout_attr(tag_body))
}

pub(super) fn is_html_void_element(name: &str) -> bool {
    HTML_VOID_ELEMENTS.binary_search(&name).is_ok()
}

pub(super) fn is_html_special_element(name: &str) -> bool {
    HTML_SPECIAL_ELEMENTS.binary_search(&name).is_ok()
}

pub(super) fn is_html_scope_marker(name: &str) -> bool {
    HTML_SCOPE_MARKERS.binary_search(&name).is_ok()
}

pub(super) fn is_html_button_scope_marker(name: &str) -> bool {
    name == "button" || is_html_scope_marker(name)
}

fn is_html_list_item_scope_marker(name: &str) -> bool {
    matches!(name, "ol" | "ul") || is_html_scope_marker(name)
}

fn is_html_table_scope_marker(name: &str) -> bool {
    matches!(name, "html" | "table" | "template")
}

pub(super) fn is_html_heading(name: &str) -> bool {
    matches!(name, "h1" | "h2" | "h3" | "h4" | "h5" | "h6")
}

pub(super) fn is_html_ignored_in_body_start_tag(name: &str) -> bool {
    matches!(name, "html" | "frame" | "frameset" | "image")
}

pub(super) fn is_html_table_internal_element(name: &str) -> bool {
    matches!(
        name,
        "caption" | "colgroup" | "tbody" | "td" | "tfoot" | "th" | "thead" | "tr"
    )
}

fn is_html_table_scoped_end_tag(name: &str) -> bool {
    name == "table"
        || matches!(
            name,
            "caption" | "tbody" | "td" | "tfoot" | "th" | "thead" | "tr"
        )
}

pub(super) fn is_html_p_closing_start_tag(name: &str) -> bool {
    HTML_P_CLOSING_START_TAGS.binary_search(&name).is_ok()
}

fn is_html_scoped_block_end_tag(name: &str) -> bool {
    HTML_SCOPED_BLOCK_END_TAGS.binary_search(&name).is_ok()
}

/// Returns `true` when `frame_tag` stops an HTML end tag `end_tag` from scanning further up the
/// open-elements stack inside a foreign integration point per WHATWG HTML5 §13.2.6.4.7–16.
pub(super) fn is_html_end_tag_stop_marker(end_tag: &str, frame_tag: &str) -> bool {
    if !is_html_scoped_block_end_tag(end_tag) {
        return is_html_special_element(frame_tag);
    }
    match end_tag {
        "p" => is_html_button_scope_marker(frame_tag),
        "li" => is_html_list_item_scope_marker(frame_tag),
        "select" => frame_tag == "template",
        _ if is_html_table_scoped_end_tag(end_tag) => is_html_table_scope_marker(frame_tag),
        _ => is_html_scope_marker(frame_tag),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_tag_tables_are_strictly_sorted() {
        for table in [
            FOREIGN_BREAKOUT_TAGS,
            HTML_VOID_ELEMENTS,
            HTML_SCOPE_MARKERS,
            HTML_P_CLOSING_START_TAGS,
            HTML_SCOPED_BLOCK_END_TAGS,
            HTML_SPECIAL_ELEMENTS,
        ] {
            assert!(
                table.windows(2).all(|w| w[0] < w[1]),
                "tag table must stay strictly sorted for binary_search"
            );
        }
    }
}
