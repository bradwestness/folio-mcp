//! WHATWG HTML5 §13.2.5.6 and §13.2.5.15–31 `<script>` data state machine.

use super::html_scan::{TagScanState, scan_tag_end};

const SCRIPT_TAG: &[u8; 6] = b"script";

#[derive(Clone, Copy)]
enum ScriptState {
    Normal,
    LessThan,
    EndTagOpen,
    EndTagName(u8),
    EscapeStart,
    EscapeStartDash,
    Escaped,
    EscapedDash,
    EscapedDashDash,
    EscapedLessThan,
    EscapedEndTagOpen,
    EscapedEndTagName(u8),
    DoubleEscapeStart(u8),
    DoubleEscaped,
    DoubleEscapedDash,
    DoubleEscapedDashDash,
    DoubleEscapedLessThan,
    DoubleEscapeEnd(u8),
}

enum ScriptStep {
    Consume(ScriptState),
    Reconsume(ScriptState),
    CloseTag,
}

/// Skips HTML5 `<script>` element content using the WHATWG HTML5 §13.2.5.6 and §13.2.5.15–31
/// script data state machine (normal, escaped after `<!--`, and double-escaped after `<script`
/// while escaped) so nested `<!--<script></script>` payloads cannot close `<script>` early.
pub(super) fn skip_script_tag_content(html: &str, cursor: usize) -> usize {
    let bytes = html.as_bytes();
    let mut i = cursor;
    let mut state = ScriptState::Normal;

    while i < bytes.len() {
        match step_script_state(state, bytes[i]) {
            ScriptStep::Consume(next) => {
                state = next;
                i += 1;
            }
            ScriptStep::Reconsume(next) => {
                state = next;
            }
            ScriptStep::CloseTag => {
                return scan_tag_end(&html[i..], TagScanState::BeforeAttrName)
                    .map_or(html.len(), |(gt, _)| i + gt + 1);
            }
        }
    }

    html.len()
}

const fn advance_script_tag_match(matched: u8, b: u8) -> u8 {
    let idx = matched as usize;
    if idx < SCRIPT_TAG.len() && SCRIPT_TAG[idx] == b.to_ascii_lowercase() {
        matched + 1
    } else {
        7
    }
}

const fn is_tag_name_boundary(b: u8) -> bool {
    b.is_ascii_whitespace() || b == b'/' || b == b'>'
}

const fn step_script_state(state: ScriptState, b: u8) -> ScriptStep {
    match state {
        ScriptState::Normal
        | ScriptState::LessThan
        | ScriptState::EndTagOpen
        | ScriptState::EndTagName(_)
        | ScriptState::EscapeStart
        | ScriptState::EscapeStartDash => step_script_normal(state, b),
        ScriptState::Escaped
        | ScriptState::EscapedDash
        | ScriptState::EscapedDashDash
        | ScriptState::EscapedLessThan
        | ScriptState::EscapedEndTagOpen
        | ScriptState::EscapedEndTagName(_)
        | ScriptState::DoubleEscapeStart(_) => step_script_escaped(state, b),
        ScriptState::DoubleEscaped
        | ScriptState::DoubleEscapedDash
        | ScriptState::DoubleEscapedDashDash
        | ScriptState::DoubleEscapedLessThan
        | ScriptState::DoubleEscapeEnd(_) => step_script_double_escaped(state, b),
    }
}

const fn step_script_normal(state: ScriptState, b: u8) -> ScriptStep {
    match state {
        ScriptState::Normal => {
            if b == b'<' {
                ScriptStep::Consume(ScriptState::LessThan)
            } else {
                ScriptStep::Consume(ScriptState::Normal)
            }
        }
        ScriptState::LessThan => match b {
            b'/' => ScriptStep::Consume(ScriptState::EndTagOpen),
            b'!' => ScriptStep::Consume(ScriptState::EscapeStart),
            _ => ScriptStep::Reconsume(ScriptState::Normal),
        },
        ScriptState::EndTagOpen => {
            if b.is_ascii_alphabetic() {
                ScriptStep::Consume(ScriptState::EndTagName(advance_script_tag_match(0, b)))
            } else {
                ScriptStep::Reconsume(ScriptState::Normal)
            }
        }
        ScriptState::EndTagName(matched) => {
            if b.is_ascii_alphabetic() {
                ScriptStep::Consume(ScriptState::EndTagName(advance_script_tag_match(
                    matched, b,
                )))
            } else if matched == 6 && is_tag_name_boundary(b) {
                ScriptStep::CloseTag
            } else {
                ScriptStep::Reconsume(ScriptState::Normal)
            }
        }
        ScriptState::EscapeStart => {
            if b == b'-' {
                ScriptStep::Consume(ScriptState::EscapeStartDash)
            } else {
                ScriptStep::Reconsume(ScriptState::Normal)
            }
        }
        ScriptState::EscapeStartDash => {
            if b == b'-' {
                ScriptStep::Consume(ScriptState::EscapedDashDash)
            } else {
                ScriptStep::Reconsume(ScriptState::Normal)
            }
        }
        _ => ScriptStep::Consume(ScriptState::Normal),
    }
}

const fn step_script_escaped(state: ScriptState, b: u8) -> ScriptStep {
    match state {
        ScriptState::Escaped | ScriptState::EscapedDash => match b {
            b'-' => ScriptStep::Consume(if matches!(state, ScriptState::Escaped) {
                ScriptState::EscapedDash
            } else {
                ScriptState::EscapedDashDash
            }),
            b'<' => ScriptStep::Consume(ScriptState::EscapedLessThan),
            _ => ScriptStep::Consume(ScriptState::Escaped),
        },
        ScriptState::EscapedDashDash => match b {
            b'-' => ScriptStep::Consume(ScriptState::EscapedDashDash),
            b'<' => ScriptStep::Consume(ScriptState::EscapedLessThan),
            b'>' => ScriptStep::Consume(ScriptState::Normal),
            _ => ScriptStep::Consume(ScriptState::Escaped),
        },
        ScriptState::EscapedLessThan => {
            if b == b'/' {
                ScriptStep::Consume(ScriptState::EscapedEndTagOpen)
            } else if b.is_ascii_alphabetic() {
                ScriptStep::Consume(ScriptState::DoubleEscapeStart(advance_script_tag_match(
                    0, b,
                )))
            } else {
                ScriptStep::Reconsume(ScriptState::Escaped)
            }
        }
        ScriptState::EscapedEndTagOpen => {
            if b.is_ascii_alphabetic() {
                ScriptStep::Consume(ScriptState::EscapedEndTagName(advance_script_tag_match(
                    0, b,
                )))
            } else {
                ScriptStep::Reconsume(ScriptState::Escaped)
            }
        }
        ScriptState::EscapedEndTagName(matched) => {
            if b.is_ascii_alphabetic() {
                ScriptStep::Consume(ScriptState::EscapedEndTagName(advance_script_tag_match(
                    matched, b,
                )))
            } else if matched == 6 && is_tag_name_boundary(b) {
                ScriptStep::CloseTag
            } else {
                ScriptStep::Reconsume(ScriptState::Escaped)
            }
        }
        ScriptState::DoubleEscapeStart(matched) => {
            if b.is_ascii_alphabetic() {
                ScriptStep::Consume(ScriptState::DoubleEscapeStart(advance_script_tag_match(
                    matched, b,
                )))
            } else if is_tag_name_boundary(b) {
                if matched == 6 {
                    ScriptStep::Consume(ScriptState::DoubleEscaped)
                } else {
                    ScriptStep::Consume(ScriptState::Escaped)
                }
            } else {
                ScriptStep::Reconsume(ScriptState::Escaped)
            }
        }
        _ => ScriptStep::Consume(ScriptState::Escaped),
    }
}

const fn step_script_double_escaped(state: ScriptState, b: u8) -> ScriptStep {
    match state {
        ScriptState::DoubleEscaped | ScriptState::DoubleEscapedDash => match b {
            b'-' => ScriptStep::Consume(if matches!(state, ScriptState::DoubleEscaped) {
                ScriptState::DoubleEscapedDash
            } else {
                ScriptState::DoubleEscapedDashDash
            }),
            b'<' => ScriptStep::Consume(ScriptState::DoubleEscapedLessThan),
            _ => ScriptStep::Consume(ScriptState::DoubleEscaped),
        },
        ScriptState::DoubleEscapedDashDash => match b {
            b'-' => ScriptStep::Consume(ScriptState::DoubleEscapedDashDash),
            b'<' => ScriptStep::Consume(ScriptState::DoubleEscapedLessThan),
            b'>' => ScriptStep::Consume(ScriptState::Normal),
            _ => ScriptStep::Consume(ScriptState::DoubleEscaped),
        },
        ScriptState::DoubleEscapedLessThan => {
            if b == b'/' {
                ScriptStep::Consume(ScriptState::DoubleEscapeEnd(0))
            } else {
                ScriptStep::Reconsume(ScriptState::DoubleEscaped)
            }
        }
        ScriptState::DoubleEscapeEnd(matched) => {
            if b.is_ascii_alphabetic() {
                ScriptStep::Consume(ScriptState::DoubleEscapeEnd(advance_script_tag_match(
                    matched, b,
                )))
            } else if is_tag_name_boundary(b) {
                if matched == 6 {
                    ScriptStep::Consume(ScriptState::Escaped)
                } else {
                    ScriptStep::Consume(ScriptState::DoubleEscaped)
                }
            } else {
                ScriptStep::Reconsume(ScriptState::DoubleEscaped)
            }
        }
        _ => ScriptStep::Consume(ScriptState::DoubleEscaped),
    }
}
