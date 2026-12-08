//! Secret redaction and untrusted-content sanitization helpers.

mod html;
mod html_attrs;
mod html_scan;
mod html_script;
mod html_state;
mod html_tags;

use std::fmt;

pub use html::html_to_plain_text;

/// Wrapper for sensitive tokens and passwords that never reveals its contents in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    /// Wraps a raw secret string.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Exposes the inner secret strictly at the authentication boundary.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

/// Removes unsafe control characters (preserving `\n` and `\t`), collapses excessive blank lines,
/// and truncates cleanly at a UTF-8 character boundary.
#[must_use]
pub fn sanitize_text(input: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(input.len().min(max_chars));
    let mut consecutive_newlines = 0u8;
    let mut char_count = 0usize;
    let mut truncated = false;

    for ch in input.chars() {
        let normalized = match ch {
            '\r' => continue,
            '\n' => {
                consecutive_newlines = consecutive_newlines.saturating_add(1);
                if consecutive_newlines > 2 {
                    continue;
                }
                '\n'
            }
            '\t' => {
                consecutive_newlines = 0;
                '\t'
            }
            c if c.is_control() || is_invisible_format_char(c) => continue,
            c => {
                consecutive_newlines = 0;
                c
            }
        };

        if char_count >= max_chars {
            truncated = true;
            break;
        }
        cleaned.push(normalized);
        char_count += 1;
    }

    let trimmed = cleaned.trim().to_string();
    if truncated {
        format!("{trimmed}\n\n[... truncated at {max_chars} characters ...]")
    } else {
        trimmed
    }
}

/// Strips unsafe control and invisible format characters, flattens line breaks and tabs to spaces,
/// and truncates cleanly at `max_chars` characters without unbounded intermediate allocation.
#[must_use]
pub fn sanitize_single_line(input: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(input.len().min(max_chars));
    let mut char_count = 0usize;
    let mut truncated = false;
    let mut prev_cr = false;

    for ch in input.chars() {
        if prev_cr && ch == '\n' {
            prev_cr = false;
            continue;
        }
        prev_cr = ch == '\r';
        let normalized = match ch {
            '\r' | '\n' | '\t' => ' ',
            c if c.is_control() || is_invisible_format_char(c) => continue,
            c => c,
        };
        if char_count >= max_chars {
            truncated = true;
            break;
        }
        cleaned.push(normalized);
        char_count += 1;
    }

    let trimmed = cleaned.trim();
    if truncated {
        format!("{trimmed} [... truncated at {max_chars} characters ...]")
    } else {
        trimmed.to_string()
    }
}

/// Returns `true` for invisible format, zero-width, bidi-override, and Unicode tag characters
/// commonly abused for hidden text or ASCII-smuggling prompt injections.
pub(crate) fn is_invisible_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_redacts_debug() {
        let secret = SecretString::new("super-secret-oauth-token");
        let debug = format!("{secret:?}");
        assert_eq!(debug, "SecretString([REDACTED])");
        assert!(!debug.contains("super-secret"));
    }

    #[test]
    fn html_to_plain_text_strips_scripts_and_decodes_entities() {
        let html = "<html><head><title>X</title><style>body{display:none}</style></head>\
            <body><p>Hello &amp; welcome!</p><script>alert(1)</script><p>Line&nbsp;2 &#39;ok&#39;</p></body></html>";
        let text = sanitize_text(&html_to_plain_text(html), 500);
        assert!(text.contains("Hello & welcome!"));
        assert!(text.contains("Line 2 'ok'"));
        assert!(!text.contains("alert(1)"));
        assert!(!text.contains("display:none"));
    }

    #[test]
    fn sanitize_strips_zero_width_and_truncates() {
        let raw = "Hi\u{200B}\u{202E}there\n\n\n\nworld";
        assert_eq!(sanitize_text(raw, 100), "Hithere\n\nworld");
        let truncated = sanitize_text("abcdefghij", 4);
        assert!(truncated.starts_with("abcd"));
        assert!(truncated.contains("truncated at 4"));
    }
}
