//! HTML5-aligned plain-text extraction for untrusted HTML email bodies.

use super::html_scan::{
    ParsedTag, TagName, parse_element_tag, skip_bogus_or_declaration, skip_cdata, skip_comment,
    skip_raw_tag_content,
};
use super::html_script::skip_script_tag_content;
use super::html_state::{ForeignNamespace, HtmlState};

/// Hard ceiling on intermediate plain text extracted from HTML before entity decoding and
/// `sanitize_text` truncation, preventing unbounded allocation on huge HTML payloads.
const MAX_HTML_PLAIN_BYTES: usize = 512 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum TagAction {
    Continue,
    EnterPlaintext,
}

/// Converts raw HTML into clean plain text, dropping comments, `<script>`, `<style>`, `<title>`,
/// `<textarea>`, `<xmp>`, `<iframe>`, `<noembed>`, `<noframes>`, `<noscript>`, `<head>`,
/// `<template>`, and non-rendered SVG/`MathML` metadata blocks as well as decoding common HTML
/// entities.
#[must_use]
pub fn html_to_plain_text(html: &str) -> String {
    let mut out = String::with_capacity((html.len() / 2).min(64 * 1024));
    let mut pos = 0usize;
    let mut raw_skip: Option<&'static str> = None;
    let mut state = HtmlState::default();

    while pos < html.len() && out.len() < MAX_HTML_PLAIN_BYTES {
        if let Some(active) = raw_skip {
            pos = if active == "script" {
                skip_script_tag_content(html, pos)
            } else {
                skip_raw_tag_content(html, pos, active)
            };
            raw_skip = None;
            continue;
        }

        let rest = &html[pos..];
        let Some(lt_rel) = rest.find('<') else {
            if !state.is_inert() {
                push_bounded(&mut out, rest);
            }
            break;
        };

        if lt_rel > 0 && !state.is_inert() && !push_bounded(&mut out, &rest[..lt_rel]) {
            break;
        }
        pos += lt_rel;

        let tag_rest = &html[pos..];
        if let Some(after_comment) = skip_comment(tag_rest) {
            pos += after_comment;
            continue;
        }
        if state.in_foreign_namespace()
            && let Some(after_cdata) = skip_cdata(tag_rest)
        {
            pos += after_cdata;
            continue;
        }

        let Some(next_ch) = tag_rest[1..].chars().next() else {
            if !state.is_inert() {
                push_bounded(&mut out, "<");
            }
            break;
        };

        if matches!(next_ch, '!' | '?') {
            pos += skip_bogus_or_declaration(tag_rest);
            continue;
        }

        if next_ch == '/' {
            pos = handle_closing_tag_open(html, pos, &mut state, &mut out);
            continue;
        }

        if !next_ch.is_ascii_alphabetic() {
            if !state.is_inert() && !push_bounded(&mut out, "<") {
                break;
            }
            pos += 1;
            continue;
        }

        let tag = parse_element_tag(html, pos, false);
        let tag_body = &html[pos + 1..tag.next_pos];
        pos = tag.next_pos;
        if handle_start_tag(&tag, tag_body, &mut raw_skip, &mut state, &mut out)
            == TagAction::EnterPlaintext
        {
            if !state.is_plaintext_inert() {
                state.clear_head();
                push_bounded(&mut out, &html[pos..]);
            }
            break;
        }
    }

    decode_basic_entities(&out)
}

/// Handles `</...` according to WHATWG HTML5 §13.2.5.7 (End tag open state):
/// - `</>` is an empty end tag (discarded).
/// - `</` immediately followed by an ASCII letter is a real end tag.
/// - Any other character after `</` (including whitespace or `_`) enters the bogus comment state,
///   stopping at the very first `>` without quote processing.
fn handle_closing_tag_open(
    html: &str,
    pos: usize,
    state: &mut HtmlState,
    out: &mut String,
) -> usize {
    let tag_rest = &html[pos..];
    match tag_rest[2..].chars().next() {
        None => html.len(),
        Some('>') => pos + 3,
        Some(ch) if ch.is_ascii_alphabetic() => {
            let tag = parse_element_tag(html, pos, true);
            handle_end_tag(&tag.name, state, out);
            tag.next_pos
        }
        Some(_) => pos + skip_bogus_or_declaration(tag_rest),
    }
}

fn handle_start_tag(
    tag: &ParsedTag,
    tag_body: &str,
    raw_skip: &mut Option<&'static str>,
    state: &mut HtmlState,
    out: &mut String,
) -> TagAction {
    if !state.start_tag_uses_html_mode(&tag.name) && !state.handle_foreign_start_tag(tag, tag_body)
    {
        return TagAction::Continue;
    }

    // Per WHATWG HTML5 §13.2.5.40 and §13.2.6, none of these HTML elements are void elements:
    // a trailing `/` on their start tag is ignored by HTML5 parsers (or part of an unquoted
    // attribute), so they always open and hide their contents.
    match tag.name.as_known_str() {
        "script" => *raw_skip = Some("script"),
        "style" => *raw_skip = Some("style"),
        "title" => *raw_skip = Some("title"),
        "textarea" => {
            state.close_select_if_open();
            *raw_skip = Some("textarea");
        }
        "xmp" => {
            state.close_p_in_button_scope();
            *raw_skip = Some("xmp");
        }
        "iframe" => *raw_skip = Some("iframe"),
        "noembed" => *raw_skip = Some("noembed"),
        "noframes" => *raw_skip = Some("noframes"),
        "noscript" => *raw_skip = Some("noscript"),
        "plaintext" => return TagAction::EnterPlaintext,
        "head" => state.enter_head(),
        "template" => state.enter_template(),
        "body" => state.enter_body(),
        "svg" => {
            if !tag.is_self_closing {
                state.enter_foreign_root(ForeignNamespace::Svg);
            }
        }
        "math" => {
            if !tag.is_self_closing {
                state.enter_foreign_root(ForeignNamespace::Math);
            }
        }
        _ => {
            state.enter_html_in_foreign(&tag.name);
            maybe_push_block_newline(tag.name.as_known_str(), state, out, true);
        }
    }
    TagAction::Continue
}

fn handle_end_tag(tag_name: &TagName, state: &mut HtmlState, out: &mut String) {
    if !state.end_tag_uses_html_mode() && !state.handle_foreign_end_tag(tag_name) {
        return;
    }

    match tag_name.as_known_str() {
        "head" => state.leave_head(),
        "template" => state.leave_template(),
        _ => {
            state.leave_html_in_foreign(tag_name);
            maybe_push_block_newline(tag_name.as_known_str(), state, out, false);
        }
    }
}

fn maybe_push_block_newline(tag_name: &str, state: &HtmlState, out: &mut String, is_opening: bool) {
    if state.is_inert() || out.ends_with("\n\n") {
        return;
    }
    let is_block = if is_opening {
        matches!(
            tag_name,
            "br" | "p"
                | "div"
                | "li"
                | "tr"
                | "h1"
                | "h2"
                | "h3"
                | "h4"
                | "h5"
                | "h6"
                | "blockquote"
        )
    } else {
        matches!(tag_name, "p" | "div" | "li" | "tr" | "blockquote")
    };
    if is_block {
        push_bounded(out, "\n");
    }
}

fn push_bounded(out: &mut String, text: &str) -> bool {
    let remaining = MAX_HTML_PLAIN_BYTES.saturating_sub(out.len());
    if remaining == 0 {
        return false;
    }
    if text.len() <= remaining {
        out.push_str(text);
        true
    } else {
        let mut end = remaining;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&text[..end]);
        false
    }
}

fn decode_basic_entities(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch != '&' {
            result.push(ch);
            continue;
        }
        let mut entity = String::new();
        let mut closed = false;
        while let Some(&next) = chars.peek() {
            if next == ';' {
                chars.next();
                closed = true;
                break;
            }
            if entity.len() >= 12 || next.is_whitespace() || next == '&' {
                break;
            }
            entity.push(next);
            chars.next();
        }
        if !closed {
            result.push('&');
            result.push_str(&entity);
            continue;
        }
        if let Some(decoded) = decode_entity(&entity) {
            result.push(decoded);
        } else {
            result.push('&');
            result.push_str(&entity);
            result.push(';');
        }
    }

    result
}

fn decode_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" | "#39" => Some('\''),
        "nbsp" => Some(' '),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            u32::from_str_radix(&entity[2..], 16)
                .ok()
                .and_then(char::from_u32)
        }
        _ if entity.starts_with('#') => entity[1..].parse::<u32>().ok().and_then(char::from_u32),
        _ => None,
    }
}
