//! Low-level WHATWG HTML5 lexical scanners for comments, CDATA, raw-text elements, and tags.

use std::collections::hash_map::{DefaultHasher, RandomState};
use std::hash::{BuildHasher, Hasher};
use std::sync::LazyLock;

const TAG_NAME_PREFIX_LIMIT: usize = 32;

static TAG_NAME_HASH_KEYS: LazyLock<(RandomState, RandomState)> =
    LazyLock::new(|| (RandomState::new(), RandomState::new()));

/// Bounded, collision-resistant ASCII-lowercased HTML5 tag name.
///
/// Tag names up to 32 UTF-8 bytes are stored verbatim in `prefix`. Longer names retain their exact
/// byte length plus a 128-bit keyed `SipHash` fingerprint of the overflow suffix so memory stays
/// `O(1)` while distinct >32-byte foreign/custom start and end tags cannot collide.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct TagName {
    prefix: String,
    full_bytes: usize,
    overflow_hash: [u64; 2],
}

impl TagName {
    pub(super) fn from_static(name: &str) -> Self {
        debug_assert!(name.len() <= TAG_NAME_PREFIX_LIMIT);
        Self {
            prefix: name.to_string(),
            full_bytes: name.len(),
            overflow_hash: [0, 0],
        }
    }

    /// Returns the exact ASCII-lowercased tag name when it fit within the 32-byte inline prefix
    /// (covering all standard HTML, SVG, and `MathML` element names), or `""` if truncated.
    pub(super) fn as_known_str(&self) -> &str {
        if self.full_bytes == self.prefix.len() {
            &self.prefix
        } else {
            ""
        }
    }
}

#[derive(Default)]
struct TagNameBuilder {
    prefix: String,
    full_bytes: usize,
    overflow: Option<(DefaultHasher, DefaultHasher)>,
}

impl TagNameBuilder {
    fn push(&mut self, ch: char) {
        let lower = ch.to_ascii_lowercase();
        let mut utf8 = [0u8; 4];
        let encoded = lower.encode_utf8(&mut utf8);
        self.full_bytes = self.full_bytes.saturating_add(encoded.len());
        if self.overflow.is_none() && self.prefix.len() + encoded.len() <= TAG_NAME_PREFIX_LIMIT {
            self.prefix.push_str(encoded);
        } else {
            let (h1, h2) = self.overflow.get_or_insert_with(|| {
                let (s1, s2) = &*TAG_NAME_HASH_KEYS;
                (s1.build_hasher(), s2.build_hasher())
            });
            h1.write(encoded.as_bytes());
            h2.write(encoded.as_bytes());
        }
    }

    fn finish(self) -> TagName {
        let overflow_hash = self
            .overflow
            .map_or([0, 0], |(h1, h2)| [h1.finish(), h2.finish()]);
        TagName {
            prefix: self.prefix,
            full_bytes: self.full_bytes,
            overflow_hash,
        }
    }
}

pub(super) struct ParsedTag {
    pub(super) name: TagName,
    pub(super) is_self_closing: bool,
    pub(super) next_pos: usize,
}

#[derive(Clone, Copy)]
pub(super) enum TagScanState {
    TagName,
    BeforeAttrName,
    AttrName,
    AfterAttrName,
    BeforeAttrValue,
    UnquotedAttrValue,
    Quoted(char),
    SelfClosingStartTag,
}

#[derive(Clone, Copy)]
enum CommentEndState {
    Normal,
    EndDash,
    End,
    EndBang,
}

/// Skips an HTML5 comment (`<!-- ... -->`, `<!-- ... --!>`, `<!-->`, or `<!--->`).
///
/// Runs in a single linear pass over the comment body per WHATWG HTML5 §13.2.5.42–50 so repeated
/// comments cannot trigger quadratic rescanning.
///
/// Note: `<![CDATA[` in `text/html` (HTML namespace) is a bogus comment terminated by the first
/// `>` and intentionally falls through to [`skip_bogus_or_declaration`]; in foreign content
/// (`<svg>` / `<math>`), callers must use [`skip_cdata`] first.
pub(super) fn skip_comment(rest: &str) -> Option<usize> {
    let body = rest.strip_prefix("<!--")?;
    if body.starts_with('>') {
        return Some(5);
    }
    if body.starts_with("->") {
        return Some(6);
    }

    let mut state = CommentEndState::Normal;
    for (idx, &b) in body.as_bytes().iter().enumerate() {
        state = match state {
            CommentEndState::Normal => {
                if b == b'-' {
                    CommentEndState::EndDash
                } else {
                    CommentEndState::Normal
                }
            }
            CommentEndState::EndDash => {
                if b == b'-' {
                    CommentEndState::End
                } else {
                    CommentEndState::Normal
                }
            }
            CommentEndState::End => match b {
                b'>' => return Some(4 + idx + 1),
                b'!' => CommentEndState::EndBang,
                b'-' => CommentEndState::End,
                _ => CommentEndState::Normal,
            },
            CommentEndState::EndBang => match b {
                b'>' => return Some(4 + idx + 1),
                b'-' => CommentEndState::EndDash,
                _ => CommentEndState::Normal,
            },
        };
    }

    Some(rest.len())
}

/// Skips an HTML5 foreign-content CDATA section (`<![CDATA[ ... ]]>`) per WHATWG HTML5 §13.2.5.42
/// and §13.2.5.70 in a single linear pass, failing closed to EOF if unterminated.
pub(super) fn skip_cdata(rest: &str) -> Option<usize> {
    let body = rest.strip_prefix("<![CDATA[")?;
    Some(body.find("]]>").map_or(rest.len(), |idx| 9 + idx + 3))
}

pub(super) fn skip_bogus_or_declaration(rest: &str) -> usize {
    rest.find('>').map_or(rest.len(), |idx| idx + 1)
}

/// Skips HTML5 RAWTEXT / RCDATA content (such as `<style>`, `<title>`, `<textarea>`, `<xmp>`,
/// `<iframe>`, `<noembed>`, `<noframes>`, and `<noscript>`) until the matching end tag or EOF.
pub(super) fn skip_raw_tag_content(html: &str, mut cursor: usize, active: &str) -> usize {
    while cursor < html.len() {
        let Some(rel) = html[cursor..].find('<') else {
            return html.len();
        };
        let lt = cursor + rel;
        let after_lt = &html[lt + 1..];
        if let Some(after_slash) = after_lt.strip_prefix('/')
            && after_slash.len() >= active.len()
            && after_slash.is_char_boundary(active.len())
            && after_slash[..active.len()].eq_ignore_ascii_case(active)
        {
            let tail = &after_slash[active.len()..];
            let valid_boundary = tail
                .chars()
                .next()
                .is_none_or(|c| c.is_ascii_whitespace() || c == '>' || c == '/');
            if valid_boundary {
                return scan_tag_end(tail, TagScanState::BeforeAttrName)
                    .map_or(html.len(), |(gt, _)| lt + 2 + active.len() + gt + 1);
            }
        }
        cursor = lt + 1;
    }
    html.len()
}

pub(super) fn parse_element_tag(html: &str, start: usize, is_closing: bool) -> ParsedTag {
    let name_start = start + if is_closing { 2 } else { 1 };
    let rest = &html[name_start..];
    let mut name_builder = TagNameBuilder::default();
    let end = scan_tag_end_with_name(rest, TagScanState::TagName, Some(&mut name_builder));
    let (next_pos, is_self_closing) = end.map_or((html.len(), false), |(gt, self_closing)| {
        (name_start + gt + 1, !is_closing && self_closing)
    });

    ParsedTag {
        name: name_builder.finish(),
        is_self_closing,
        next_pos,
    }
}

/// Scans an HTML5 tag body from `initial_state` to its closing `>`, returning `(gt_offset,
/// is_self_closing)` within `rest` (or `None` if unclosed at EOF).
pub(super) fn scan_tag_end(rest: &str, initial_state: TagScanState) -> Option<(usize, bool)> {
    scan_tag_end_with_name(rest, initial_state, None)
}

/// Follows WHATWG HTML5 §13.2.5.8 and §13.2.5.32–40 so quotes only begin an attribute value in
/// `BeforeAttrValue` (after `=`), tag names read until ASCII whitespace, `/`, or `>`, and
/// `is_self_closing` is `true` only when `/` immediately precedes `>` outside attribute values.
fn scan_tag_end_with_name(
    rest: &str,
    initial_state: TagScanState,
    mut name_out: Option<&mut TagNameBuilder>,
) -> Option<(usize, bool)> {
    let mut state = initial_state;
    for (idx, ch) in rest.char_indices() {
        match state {
            TagScanState::TagName => match ch {
                '>' => return Some((idx, false)),
                '/' => state = TagScanState::SelfClosingStartTag,
                c if c.is_ascii_whitespace() => state = TagScanState::BeforeAttrName,
                c => {
                    if let Some(name) = name_out.as_deref_mut() {
                        name.push(c);
                    }
                }
            },
            TagScanState::BeforeAttrName => match ch {
                '>' => return Some((idx, false)),
                '/' => state = TagScanState::SelfClosingStartTag,
                c if c.is_ascii_whitespace() => {}
                _ => state = TagScanState::AttrName,
            },
            TagScanState::AttrName => match ch {
                '>' => return Some((idx, false)),
                '/' => state = TagScanState::SelfClosingStartTag,
                c if c.is_ascii_whitespace() => state = TagScanState::AfterAttrName,
                '=' => state = TagScanState::BeforeAttrValue,
                _ => {}
            },
            TagScanState::AfterAttrName => match ch {
                '>' => return Some((idx, false)),
                '/' => state = TagScanState::SelfClosingStartTag,
                c if c.is_ascii_whitespace() => {}
                '=' => state = TagScanState::BeforeAttrValue,
                _ => state = TagScanState::AttrName,
            },
            TagScanState::BeforeAttrValue => match ch {
                '>' => return Some((idx, false)),
                c if c.is_ascii_whitespace() => {}
                '"' | '\'' => state = TagScanState::Quoted(ch),
                _ => state = TagScanState::UnquotedAttrValue,
            },
            TagScanState::UnquotedAttrValue => match ch {
                '>' => return Some((idx, false)),
                c if c.is_ascii_whitespace() => state = TagScanState::BeforeAttrName,
                _ => {}
            },
            TagScanState::Quoted(q) => {
                if ch == q {
                    state = TagScanState::BeforeAttrName;
                }
            }
            TagScanState::SelfClosingStartTag => match ch {
                '>' => return Some((idx, true)),
                '/' => {}
                c if c.is_ascii_whitespace() => state = TagScanState::BeforeAttrName,
                _ => state = TagScanState::AttrName,
            },
        }
    }
    None
}
