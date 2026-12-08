//! WHATWG HTML5 §13.2.5.32–40 and §13.2.5.72–80 start-tag attribute scanners for foreign-content
//! integration points (`<annotation-xml encoding=...>`) and `<font color|face|size>` breakout.

use super::html_scan::TagScanState;

/// Maximum ASCII-lowercased attribute name length buffered (`"encoding"` is 8 bytes).
const MAX_ATTR_NAME_BYTES: usize = 16;

/// Maximum decoded attribute value length buffered (`"application/xhtml+xml"` is 21 bytes).
const MAX_DECODED_VAL_BYTES: usize = 24;

/// Returns `true` when a `MathML` `<annotation-xml>` start tag body (starting after `<`) has its
/// first `encoding` attribute set to `text/html` or `application/xhtml+xml` (ASCII
/// case-insensitive, after HTML5 character reference decoding), making it an HTML integration
/// point per WHATWG HTML5 §13.2.6.5.
pub(super) fn has_html_annotation_xml_encoding(tag_body: &str) -> bool {
    scan_tag_attributes(tag_body, AttrScanMode::AnnotationXmlEncoding)
}

/// Returns `true` when an SVG/`MathML` `<font>` start tag body (starting after `<`) has any
/// attribute whose ASCII-lowercased name is `color`, `face`, or `size`, triggering foreign-content
/// breakout per WHATWG HTML5 §13.2.6.5.
pub(super) fn has_font_breakout_attr(tag_body: &str) -> bool {
    scan_tag_attributes(tag_body, AttrScanMode::FontBreakout)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AttrScanMode {
    AnnotationXmlEncoding,
    FontBreakout,
}

fn scan_tag_attributes(tag_body: &str, mode: AttrScanMode) -> bool {
    let mut scanner = AttrScanner::new(mode);
    for ch in tag_body.chars() {
        if let Some(result) = scanner.step(ch) {
            return result;
        }
    }
    false
}

struct AttrScanner {
    mode: AttrScanMode,
    state: TagScanState,
    attr_name: String,
    attr_name_overflow: bool,
    attr_val: AttrValueDecoder,
}

impl AttrScanner {
    fn new(mode: AttrScanMode) -> Self {
        Self {
            mode,
            state: TagScanState::TagName,
            attr_name: String::new(),
            attr_name_overflow: false,
            attr_val: AttrValueDecoder::default(),
        }
    }

    fn begin_attr(&mut self, first: char) {
        self.attr_name.clear();
        self.attr_name_overflow = false;
        self.attr_val.clear();
        self.push_attr_name(first);
        self.state = TagScanState::AttrName;
    }

    fn push_attr_name(&mut self, ch: char) {
        let lower = ch.to_ascii_lowercase();
        if !self.attr_name_overflow
            && self.attr_name.len() + lower.len_utf8() <= MAX_ATTR_NAME_BYTES
        {
            self.attr_name.push(lower);
        } else {
            self.attr_name_overflow = true;
        }
    }

    fn wants_value(&self) -> bool {
        self.mode == AttrScanMode::AnnotationXmlEncoding
            && !self.attr_name_overflow
            && self.attr_name == "encoding"
    }

    fn finish_attr(&mut self) -> Option<bool> {
        if self.attr_name_overflow {
            return None;
        }
        match self.mode {
            AttrScanMode::AnnotationXmlEncoding => {
                if self.attr_name == "encoding" {
                    self.attr_val.finish();
                    Some(self.attr_val.matches_html_encoding())
                } else {
                    None
                }
            }
            AttrScanMode::FontBreakout => {
                if matches!(self.attr_name.as_str(), "color" | "face" | "size") {
                    Some(true)
                } else {
                    None
                }
            }
        }
    }

    fn step(&mut self, ch: char) -> Option<bool> {
        match self.state {
            TagScanState::TagName => match ch {
                '>' => return Some(false),
                '/' => self.state = TagScanState::SelfClosingStartTag,
                c if c.is_ascii_whitespace() => self.state = TagScanState::BeforeAttrName,
                _ => {}
            },
            TagScanState::BeforeAttrName => match ch {
                '>' => return Some(false),
                '/' => self.state = TagScanState::SelfClosingStartTag,
                c if c.is_ascii_whitespace() => {}
                c => self.begin_attr(c),
            },
            TagScanState::AttrName => match ch {
                '>' => return Some(self.finish_attr().unwrap_or(false)),
                '/' => {
                    if let Some(res) = self.finish_attr() {
                        return Some(res);
                    }
                    self.state = TagScanState::SelfClosingStartTag;
                }
                c if c.is_ascii_whitespace() => self.state = TagScanState::AfterAttrName,
                '=' => self.state = TagScanState::BeforeAttrValue,
                c => self.push_attr_name(c),
            },
            TagScanState::AfterAttrName => match ch {
                '>' => return Some(self.finish_attr().unwrap_or(false)),
                '/' => {
                    if let Some(res) = self.finish_attr() {
                        return Some(res);
                    }
                    self.state = TagScanState::SelfClosingStartTag;
                }
                c if c.is_ascii_whitespace() => {}
                '=' => self.state = TagScanState::BeforeAttrValue,
                c => {
                    if let Some(res) = self.finish_attr() {
                        return Some(res);
                    }
                    self.begin_attr(c);
                }
            },
            TagScanState::BeforeAttrValue => match ch {
                '>' => return Some(self.finish_attr().unwrap_or(false)),
                c if c.is_ascii_whitespace() => {}
                '"' | '\'' => self.state = TagScanState::Quoted(ch),
                c => {
                    if self.wants_value() {
                        self.attr_val.push(c);
                    }
                    self.state = TagScanState::UnquotedAttrValue;
                }
            },
            TagScanState::UnquotedAttrValue => match ch {
                '>' => return Some(self.finish_attr().unwrap_or(false)),
                c if c.is_ascii_whitespace() => {
                    if let Some(res) = self.finish_attr() {
                        return Some(res);
                    }
                    self.state = TagScanState::BeforeAttrName;
                }
                c => {
                    if self.wants_value() {
                        self.attr_val.push(c);
                    }
                }
            },
            TagScanState::Quoted(q) => {
                if ch == q {
                    if let Some(res) = self.finish_attr() {
                        return Some(res);
                    }
                    self.state = TagScanState::BeforeAttrName;
                } else if self.wants_value() {
                    self.attr_val.push(ch);
                }
            }
            TagScanState::SelfClosingStartTag => match ch {
                '>' => return Some(false),
                '/' => {}
                c if c.is_ascii_whitespace() => self.state = TagScanState::BeforeAttrName,
                c => self.begin_attr(c),
            },
        }
        None
    }
}

#[derive(Default)]
enum CharRefState {
    #[default]
    Plain,
    Amp,
    NumericStart,
    HexStart,
    Decimal(u32),
    Hex(u32),
    Named {
        len: u8,
        bytes: [u8; 8],
        overflow: bool,
    },
}

/// Decodes WHATWG HTML5 §13.2.5.72–80 character references inside an `encoding` attribute value
/// into a bounded ASCII-lowercased buffer.
#[derive(Default)]
struct AttrValueDecoder {
    buf: String,
    overflow: bool,
    ref_state: CharRefState,
}

impl AttrValueDecoder {
    fn clear(&mut self) {
        self.buf.clear();
        self.overflow = false;
        self.ref_state = CharRefState::Plain;
    }

    fn matches_html_encoding(&self) -> bool {
        !self.overflow && matches!(self.buf.as_str(), "text/html" | "application/xhtml+xml")
    }

    fn push_decoded(&mut self, ch: char) {
        let lower = ch.to_ascii_lowercase();
        if !self.overflow && self.buf.len() + lower.len_utf8() <= MAX_DECODED_VAL_BYTES {
            self.buf.push(lower);
        } else {
            self.overflow = true;
        }
    }

    fn push_numeric_codepoint(&mut self, cp: u32) {
        // Per WHATWG HTML5 §13.2.5.80, 0x00 maps to U+FFFD and any non-ASCII code point cannot
        // match "text/html" or "application/xhtml+xml".
        if (0x01..=0x7F).contains(&cp)
            && let Some(ch) = char::from_u32(cp)
        {
            self.push_decoded(ch);
        } else {
            self.overflow = true;
        }
    }

    fn push_plain(&mut self, ch: char) {
        if ch == '&' {
            self.ref_state = CharRefState::Amp;
        } else {
            self.push_decoded(ch);
        }
    }

    fn push(&mut self, ch: char) {
        let state = std::mem::take(&mut self.ref_state);
        match state {
            CharRefState::Plain => self.push_plain(ch),
            CharRefState::Amp => {
                if ch == '#' {
                    self.ref_state = CharRefState::NumericStart;
                } else if ch.is_ascii_alphabetic() {
                    let mut bytes = [0u8; 8];
                    bytes[0] = ch as u8;
                    self.ref_state = CharRefState::Named {
                        len: 1,
                        bytes,
                        overflow: false,
                    };
                } else {
                    self.overflow = true;
                    self.push_plain(ch);
                }
            }
            CharRefState::NumericStart => {
                if matches!(ch, 'x' | 'X') {
                    self.ref_state = CharRefState::HexStart;
                } else if let Some(d) = ch.to_digit(10) {
                    self.ref_state = CharRefState::Decimal(d);
                } else {
                    self.overflow = true;
                    self.push_plain(ch);
                }
            }
            CharRefState::HexStart => {
                if let Some(d) = ch.to_digit(16) {
                    self.ref_state = CharRefState::Hex(d);
                } else {
                    self.overflow = true;
                    self.push_plain(ch);
                }
            }
            CharRefState::Decimal(cp) => {
                if let Some(d) = ch.to_digit(10) {
                    let next = cp.saturating_mul(10).saturating_add(d).min(0x11_0000);
                    self.ref_state = CharRefState::Decimal(next);
                } else {
                    self.push_numeric_codepoint(cp);
                    if ch != ';' {
                        self.push_plain(ch);
                    }
                }
            }
            CharRefState::Hex(cp) => {
                if let Some(d) = ch.to_digit(16) {
                    let next = cp.saturating_mul(16).saturating_add(d).min(0x11_0000);
                    self.ref_state = CharRefState::Hex(next);
                } else {
                    self.push_numeric_codepoint(cp);
                    if ch != ';' {
                        self.push_plain(ch);
                    }
                }
            }
            CharRefState::Named {
                len,
                mut bytes,
                mut overflow,
            } => {
                if ch.is_ascii_alphanumeric() {
                    let next_len = if usize::from(len) < bytes.len() {
                        bytes[usize::from(len)] = ch as u8;
                        len + 1
                    } else {
                        overflow = true;
                        len
                    };
                    self.ref_state = CharRefState::Named {
                        len: next_len,
                        bytes,
                        overflow,
                    };
                } else if ch == ';' {
                    if overflow {
                        self.overflow = true;
                    } else {
                        match &bytes[..usize::from(len)] {
                            b"sol" => self.push_decoded('/'),
                            b"plus" => self.push_decoded('+'),
                            _ => self.overflow = true,
                        }
                    }
                } else {
                    self.overflow = true;
                    self.push_plain(ch);
                }
            }
        }
    }

    fn finish(&mut self) {
        match std::mem::take(&mut self.ref_state) {
            CharRefState::Plain => {}
            CharRefState::Decimal(cp) | CharRefState::Hex(cp) => self.push_numeric_codepoint(cp),
            CharRefState::Amp
            | CharRefState::NumericStart
            | CharRefState::HexStart
            | CharRefState::Named { .. } => self.overflow = true,
        }
    }
}
