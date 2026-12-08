//! Secret redaction and untrusted-content sanitization helpers.

use std::fmt;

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

/// Converts raw HTML into clean plain text, dropping `<script>`, `<style>`, and `<head>` blocks
/// as well as decoding common HTML entities.
#[must_use]
pub fn html_to_plain_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len() / 2);
    let mut chars = html.chars().peekable();
    let mut skip_tag: Option<&'static str> = None;

    while let Some(ch) = chars.next() {
        if ch == '<' {
            let mut tag = String::new();
            for tc in chars.by_ref() {
                if tc == '>' {
                    break;
                }
                if tag.len() < 64 {
                    tag.push(tc);
                }
            }
            let lower = tag.trim().to_ascii_lowercase();
            let name = lower
                .trim_start_matches('/')
                .split(|c: char| c.is_whitespace() || c == '/')
                .next()
                .unwrap_or("");
            let is_closing = lower.starts_with('/');

            if let Some(active) = skip_tag {
                if is_closing && name == active {
                    skip_tag = None;
                }
                continue;
            }

            if !is_closing {
                match name {
                    "script" => skip_tag = Some("script"),
                    "style" => skip_tag = Some("style"),
                    "head" => skip_tag = Some("head"),
                    "br" | "p" | "div" | "li" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6"
                    | "blockquote" => out.push('\n'),
                    _ => {}
                }
            } else if matches!(name, "p" | "div" | "li" | "tr" | "blockquote") {
                out.push('\n');
            }
        } else if skip_tag.is_none() {
            out.push(ch);
        }
    }

    decode_basic_entities(&out)
}

/// Returns `true` for zero-width and bidi-override characters often used to hide text.
fn is_invisible_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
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
