//! HTML5 inert-container and foreign-content (`<svg>` / `<math>`) scope tracking.

use super::html_scan::{ParsedTag, TagName};
pub(super) use super::html_tags::ForeignNamespace;
use super::html_tags::{
    IntegrationKind, classify_foreign_element, is_foreign_breakout_start_tag,
    is_html_button_scope_marker, is_html_end_tag_stop_marker, is_html_heading,
    is_html_ignored_in_body_start_tag, is_html_p_closing_start_tag, is_html_scope_marker,
    is_html_special_element, is_html_table_internal_element, is_html_void_element,
};

/// Hard ceiling on nested foreign-content stack frames so pathological `<svg><svg>...` payloads
/// cannot consume unbounded memory; exceeding this ceiling fails closed (inert until EOF).
const MAX_FOREIGN_STACK_DEPTH: usize = 512;

enum ScopeFrame {
    Foreign {
        ns: ForeignNamespace,
        name: TagName,
        inert: bool,
        integration: IntegrationKind,
    },
    HtmlInForeign {
        name: TagName,
    },
}

#[derive(Default)]
pub(super) struct HtmlState {
    head: usize,
    template: usize,
    foreign_stack: Vec<ScopeFrame>,
    foreign_inert: usize,
    overflow_inert: bool,
}

impl HtmlState {
    pub(super) fn is_inert(&self) -> bool {
        self.head > 0
            || self.template > 0
            || self.foreign_inert > 0
            || self.overflow_inert
            || self.in_non_text_svg()
    }

    /// Returns `true` when `<plaintext>` must fail closed to EOF because a non-`<head>` inert
    /// container (such as `<template>` or SVG `<desc>`/`<title>`/`<defs>`/`<symbol>`) can never
    /// close once the tokenizer permanently enters PLAINTEXT state.
    pub(super) const fn is_plaintext_inert(&self) -> bool {
        self.template > 0 || self.foreign_inert > 0 || self.overflow_inert
    }

    /// Returns `true` when the current node is in a foreign namespace (SVG or `MathML`), enabling
    /// real `<![CDATA[...]]>` sections per WHATWG HTML5 §13.2.5.42.
    pub(super) fn in_foreign_namespace(&self) -> bool {
        matches!(self.foreign_stack.last(), Some(ScopeFrame::Foreign { .. }))
    }

    pub(super) const fn clear_head(&mut self) {
        self.head = 0;
    }

    /// Per WHATWG HTML5 §13.2.6.1, decides whether a start tag is processed using HTML rules
    /// rather than foreign-content rules.
    pub(super) fn start_tag_uses_html_mode(&self, tag_name: &TagName) -> bool {
        let known = tag_name.as_known_str();
        match self.foreign_stack.last() {
            None
            | Some(
                ScopeFrame::HtmlInForeign { .. }
                | ScopeFrame::Foreign {
                    integration: IntegrationKind::Html,
                    ..
                },
            ) => true,
            Some(ScopeFrame::Foreign {
                integration: IntegrationKind::MathText,
                ..
            }) => !matches!(known, "mglyph" | "malignmark"),
            Some(ScopeFrame::Foreign {
                ns: ForeignNamespace::Math,
                name,
                ..
            }) if name.as_known_str() == "annotation-xml" && known == "svg" => true,
            Some(ScopeFrame::Foreign { .. }) => false,
        }
    }

    /// Per WHATWG HTML5 §13.2.6.1, end tags are processed in HTML mode only when the current node
    /// is in the HTML namespace (empty foreign stack or an `HtmlInForeign` element).
    pub(super) fn end_tag_uses_html_mode(&self) -> bool {
        !self.in_foreign_namespace()
    }

    pub(super) fn enter_head(&mut self) {
        self.head = self.head.saturating_add(1);
    }

    pub(super) fn leave_head(&mut self) {
        self.head = self.head.saturating_sub(1);
    }

    pub(super) fn enter_body(&mut self) {
        if self.template == 0 {
            // HTML5 implicitly closes an unclosed <head> when <body> begins.
            self.head = 0;
        }
    }

    pub(super) fn enter_template(&mut self) {
        if self.foreign_stack.is_empty() {
            self.template = self.template.saturating_add(1);
        } else {
            self.push_frame(ScopeFrame::HtmlInForeign {
                name: TagName::from_static("template"),
            });
        }
    }

    pub(super) fn leave_template(&mut self) {
        if self.foreign_stack.is_empty() {
            self.template = self.template.saturating_sub(1);
            return;
        }
        if let Some(idx) = self.foreign_stack.iter().rposition(|f| {
            matches!(f, ScopeFrame::HtmlInForeign { name } if name.as_known_str() == "template")
        }) {
            self.pop_down_to(idx);
        } else if self.template > 0 {
            self.pop_down_to(0);
            self.template = self.template.saturating_sub(1);
        }
    }

    pub(super) fn enter_foreign_root(&mut self, ns: ForeignNamespace) {
        let name = match ns {
            ForeignNamespace::Svg => TagName::from_static("svg"),
            ForeignNamespace::Math => TagName::from_static("math"),
        };
        self.push_frame(ScopeFrame::Foreign {
            ns,
            name,
            inert: false,
            integration: IntegrationKind::None,
        });
    }

    /// Closes an open `<p>` element in button scope inside foreign content per WHATWG HTML5
    /// §13.2.6.4.7.
    pub(super) fn close_p_in_button_scope(&mut self) {
        if let Some(idx) = self.find_html_in_foreign_from(
            self.foreign_stack.len(),
            |name| name.as_known_str() == "p",
            is_html_button_scope_marker,
        ) {
            self.pop_down_to(idx);
        }
    }

    /// Closes an open HTML `<select>` element in the current foreign scope (stopping at
    /// `<template>` or foreign boundaries) per WHATWG HTML5 §13.2.6.4.16.
    pub(super) fn close_select_if_open(&mut self) -> bool {
        if let Some(idx) = self.find_html_in_foreign_from(
            self.foreign_stack.len(),
            |name| name.as_known_str() == "select",
            |frame| frame == "template",
        ) {
            self.pop_down_to(idx);
            return true;
        }
        false
    }

    /// Tracks an HTML start tag opened inside a foreign integration point so `<![CDATA[` and
    /// closing tags stay synchronized with the HTML namespace.
    pub(super) fn enter_html_in_foreign(&mut self, tag_name: &TagName) {
        if self.foreign_stack.is_empty() {
            return;
        }
        let known = tag_name.as_known_str();
        if is_html_ignored_in_body_start_tag(known) {
            return;
        }
        if is_html_table_internal_element(known)
            && !self.has_open_html_tag_in_current_scope("table")
        {
            return;
        }
        if known == "form" && self.has_open_html_tag_in_current_scope("form") {
            return;
        }
        if known == "select" && self.close_select_if_open() {
            return;
        }
        if matches!(known, "input" | "keygen") {
            self.close_select_if_open();
        }
        if matches!(known, "li" | "dd" | "dt") {
            self.close_list_or_def_item_if_open(known);
        }
        if is_html_p_closing_start_tag(known) {
            self.close_p_in_button_scope();
        }
        if is_html_void_element(known) {
            return;
        }
        self.apply_implicit_start_tag_closes(known);
        self.push_frame(ScopeFrame::HtmlInForeign {
            name: tag_name.clone(),
        });
    }

    /// Processes an HTML end tag while inside a foreign integration point, stopping at scope
    /// markers, special HTML elements, or foreign boundaries per WHATWG HTML5 §13.2.6.4.7.
    pub(super) fn leave_html_in_foreign(&mut self, tag_name: &TagName) {
        if self.foreign_stack.is_empty() {
            return;
        }
        let start = self.foreign_stack.len();
        self.close_html_in_foreign_from(start, tag_name);
    }

    /// Processes a start tag in foreign content per WHATWG HTML5 §13.2.6.5.
    ///
    /// Returns `true` when the tag is an HTML breakout start tag that popped out of foreign
    /// content and must be reprocessed in HTML mode.
    pub(super) fn handle_foreign_start_tag(&mut self, tag: &ParsedTag, tag_body: &str) -> bool {
        let known = tag.name.as_known_str();
        if is_foreign_breakout_start_tag(known, tag_body) {
            self.pop_foreign_to_breakout_boundary();
            return true;
        }
        if tag.is_self_closing {
            return false;
        }
        let Some(ScopeFrame::Foreign { ns, .. }) = self.foreign_stack.last() else {
            return true;
        };
        let ns = *ns;
        let in_svg_text = ns == ForeignNamespace::Svg && svg_text_ancestor_in(&self.foreign_stack);
        let (inert, integration) = classify_foreign_element(ns, known, tag_body, in_svg_text);
        self.push_frame(ScopeFrame::Foreign {
            ns,
            name: tag.name.clone(),
            inert,
            integration,
        });
        false
    }

    /// Processes an end tag in foreign content per WHATWG HTML5 §13.2.6.5.
    ///
    /// Returns `true` when `</br>` or `</p>` broke out to HTML mode and should be reprocessed.
    pub(super) fn handle_foreign_end_tag(&mut self, tag_name: &TagName) -> bool {
        let known = tag_name.as_known_str();
        if matches!(known, "br" | "p") {
            self.pop_foreign_to_breakout_boundary();
            return true;
        }
        let mut crossed_foreign_scope_marker = false;
        for idx in (0..self.foreign_stack.len()).rev() {
            match &self.foreign_stack[idx] {
                ScopeFrame::Foreign {
                    ns,
                    name,
                    integration,
                    ..
                } => {
                    if name == tag_name {
                        self.pop_down_to(idx);
                        return false;
                    }
                    if *integration != IntegrationKind::None
                        || (*ns == ForeignNamespace::Math
                            && name.as_known_str() == "annotation-xml")
                    {
                        crossed_foreign_scope_marker = true;
                    }
                }
                ScopeFrame::HtmlInForeign { .. } => {
                    if known == "template" {
                        self.leave_template();
                    } else if !crossed_foreign_scope_marker {
                        self.close_html_in_foreign_from(idx + 1, tag_name);
                    }
                    return false;
                }
            }
        }
        if known == "template" && self.template > 0 {
            self.pop_down_to(0);
            self.template = self.template.saturating_sub(1);
        }
        false
    }

    /// Returns `true` when the current node is in the SVG namespace and cannot render bare text
    /// nodes per SVG 1.1/2 rendering rules.
    ///
    /// SVG only renders character data inside `<foreignObject>`, `<text>`, or inline text
    /// containers (`<tspan>`, `<textPath>`, `<a>`) nested directly within an open `<text>` element.
    fn in_non_text_svg(&self) -> bool {
        let Some(ScopeFrame::Foreign {
            ns: ForeignNamespace::Svg,
            name,
            ..
        }) = self.foreign_stack.last()
        else {
            return false;
        };
        match name.as_known_str() {
            "foreignobject" | "text" => false,
            "tspan" | "textpath" | "a" => !self.has_enclosing_svg_text(),
            _ => true,
        }
    }

    fn has_enclosing_svg_text(&self) -> bool {
        let prefix_len = self.foreign_stack.len().saturating_sub(1);
        svg_text_ancestor_in(&self.foreign_stack[..prefix_len])
    }

    fn has_open_html_tag_in_current_scope(&self, target: &str) -> bool {
        self.find_html_in_foreign_from(
            self.foreign_stack.len(),
            |name| name.as_known_str() == target,
            |frame| frame == "template",
        )
        .is_some()
    }

    fn apply_implicit_start_tag_closes(&mut self, known: &str) {
        if is_html_heading(known) {
            if matches!(
                self.foreign_stack.last(),
                Some(ScopeFrame::HtmlInForeign { name }) if is_html_heading(name.as_known_str())
            ) {
                self.pop_frame();
            }
        } else if known == "option" {
            self.pop_top_html_if("option");
        } else if known == "optgroup" {
            self.pop_top_html_if("option");
            if self.has_open_html_tag_in_current_scope("select") {
                self.pop_top_html_if("optgroup");
            }
        } else if matches!(known, "button" | "a" | "nobr")
            && let Some(idx) = self.find_html_in_foreign_from(
                self.foreign_stack.len(),
                |name| name.as_known_str() == known,
                is_html_scope_marker,
            )
        {
            self.pop_down_to(idx);
        }
    }

    fn pop_top_html_if(&mut self, target: &str) {
        if matches!(
            self.foreign_stack.last(),
            Some(ScopeFrame::HtmlInForeign { name }) if name.as_known_str() == target
        ) {
            self.pop_frame();
        }
    }

    fn close_list_or_def_item_if_open(&mut self, tag_name: &str) {
        if let Some(idx) = self.find_html_in_foreign_from(
            self.foreign_stack.len(),
            |name| {
                let known = name.as_known_str();
                if tag_name == "li" {
                    known == "li"
                } else {
                    matches!(known, "dd" | "dt")
                }
            },
            |frame| is_html_special_element(frame) && !matches!(frame, "address" | "div" | "p"),
        ) {
            self.pop_down_to(idx);
        }
    }

    fn close_html_in_foreign_from(&mut self, end_exclusive: usize, tag_name: &TagName) {
        let known = tag_name.as_known_str();
        let is_heading = is_html_heading(known);
        if let Some(idx) = self.find_html_in_foreign_from(
            end_exclusive,
            |name| {
                if is_heading {
                    is_html_heading(name.as_known_str())
                } else {
                    name == tag_name
                }
            },
            |frame| is_html_end_tag_stop_marker(known, frame),
        ) {
            self.pop_down_to(idx);
        }
    }

    fn find_html_in_foreign_from(
        &self,
        end_exclusive: usize,
        mut matches: impl FnMut(&TagName) -> bool,
        mut stops: impl FnMut(&str) -> bool,
    ) -> Option<usize> {
        for idx in (0..end_exclusive).rev() {
            match &self.foreign_stack[idx] {
                ScopeFrame::HtmlInForeign { name } => {
                    if matches(name) {
                        return Some(idx);
                    }
                    if stops(name.as_known_str()) {
                        return None;
                    }
                }
                ScopeFrame::Foreign { .. } => return None,
            }
        }
        None
    }

    /// Pops foreign elements while the current node is neither an integration point nor in the
    /// HTML namespace, matching WHATWG HTML5 §13.2.6.5 verbatim.
    fn pop_foreign_to_breakout_boundary(&mut self) {
        while matches!(
            self.foreign_stack.last(),
            Some(ScopeFrame::Foreign {
                integration: IntegrationKind::None,
                ..
            })
        ) {
            self.pop_frame();
        }
    }

    fn push_frame(&mut self, frame: ScopeFrame) {
        if self.foreign_stack.len() >= MAX_FOREIGN_STACK_DEPTH {
            self.overflow_inert = true;
            return;
        }
        match &frame {
            ScopeFrame::Foreign { inert: true, .. } => {
                self.foreign_inert = self.foreign_inert.saturating_add(1);
            }
            ScopeFrame::HtmlInForeign { name } if name.as_known_str() == "template" => {
                self.template = self.template.saturating_add(1);
            }
            _ => {}
        }
        self.foreign_stack.push(frame);
    }

    fn pop_frame(&mut self) {
        let Some(frame) = self.foreign_stack.pop() else {
            return;
        };
        match frame {
            ScopeFrame::Foreign { inert: true, .. } => {
                self.foreign_inert = self.foreign_inert.saturating_sub(1);
            }
            ScopeFrame::HtmlInForeign { name } if name.as_known_str() == "template" => {
                self.template = self.template.saturating_sub(1);
            }
            _ => {}
        }
    }

    fn pop_down_to(&mut self, target_len: usize) {
        while self.foreign_stack.len() > target_len {
            self.pop_frame();
        }
    }
}

fn svg_text_ancestor_in(frames: &[ScopeFrame]) -> bool {
    for frame in frames.iter().rev() {
        match frame {
            ScopeFrame::Foreign {
                ns: ForeignNamespace::Svg,
                name,
                ..
            } => match name.as_known_str() {
                "text" => return true,
                "tspan" | "textpath" | "a" => {}
                _ => return false,
            },
            _ => return false,
        }
    }
    false
}
