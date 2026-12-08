//! Credential and auth-header redaction for untrusted HTTP error response previews.

use base64::Engine as _;

use crate::model::AuthMethod;
use crate::webdav::content_line::strip_prefix_ignore_ascii_case;

/// Sanitizes and redacts an untrusted HTTP error body preview so active OAuth2 tokens,
/// Basic credentials, raw passwords, and echoed `Authorization` / `Bearer` / `Basic`
/// headers can never leak into error messages or MCP tool outputs.
pub(crate) fn redact_http_error_preview(
    raw: &str,
    auth: &AuthMethod,
    max_scan_bytes: usize,
) -> String {
    let sanitized_full = crate::sanitize::sanitize_text(raw, max_scan_bytes);
    if matches_active_secret(raw, &sanitized_full, auth, max_scan_bytes) {
        return "[response body redacted]".to_string();
    }
    let scrubbed = scrub_auth_headers(&sanitized_full);
    crate::sanitize::sanitize_single_line(&scrubbed, 240)
}

fn matches_active_secret(
    raw: &str,
    sanitized_full: &str,
    auth: &AuthMethod,
    max_scan_bytes: usize,
) -> bool {
    if contains_active_secret(raw, auth) || contains_active_secret(sanitized_full, auth) {
        return true;
    }
    let normalized_sanitized = normalize_encoded_text(sanitized_full);
    if contains_active_secret(&normalized_sanitized, auth) {
        return true;
    }
    if raw.len() > max_scan_bytes {
        let normalized_raw = normalize_encoded_text(raw);
        if contains_active_secret(&normalized_raw, auth) {
            return true;
        }
    }
    false
}

/// Decodes common transport encodings (JSON escapes, HTML/XML entities, URL percent-encoding)
/// so encoded echoes of active tokens or Basic credentials still trigger full redaction.
fn normalize_encoded_text(input: &str) -> String {
    let json_unescaped = unescape_json_text(input);
    let html_decoded = decode_html_entities(&json_unescaped);
    percent_decode_lossy(&html_decoded)
}

fn unescape_json_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(ch) = rest.chars().next() {
        rest = &rest[ch.len_utf8()..];
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(next) = rest.chars().next() else {
            out.push('\\');
            break;
        };
        match next {
            '/' | '\\' | '"' | '\'' => {
                out.push(next);
                rest = &rest[1..];
            }
            'u' | 'U' => {
                let tail = &rest[1..];
                if tail.len() >= 4
                    && tail.as_bytes()[..4].iter().all(u8::is_ascii_hexdigit)
                    && let Ok(code) = u32::from_str_radix(&tail[..4], 16)
                    && let Some(decoded) = char::from_u32(code)
                {
                    out.push(decoded);
                    rest = &tail[4..];
                } else {
                    out.push('\\');
                    out.push(next);
                    rest = tail;
                }
            }
            _ => {
                out.push('\\');
                out.push(next);
                rest = &rest[next.len_utf8()..];
            }
        }
    }
    out
}

fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(ch) = rest.chars().next() {
        if ch == '&' {
            let tail = &rest.as_bytes()[1..];
            let limit = tail.len().min(11);
            if let Some(semi) = tail[..limit].iter().position(|&b| b == b';')
                && let Some(decoded) = parse_html_entity(&rest[1..=semi])
            {
                out.push(decoded);
                rest = &rest[semi + 2..];
                continue;
            }
        }
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    out
}

fn parse_html_entity(entity: &str) -> Option<char> {
    match entity.to_ascii_lowercase().as_str() {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        s if s.starts_with("#x") => u32::from_str_radix(&s[2..], 16)
            .ok()
            .and_then(char::from_u32),
        s if s.starts_with('#') => s[1..].parse::<u32>().ok().and_then(char::from_u32),
        _ => None,
    }
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out)
        .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn contains_active_secret(haystack: &str, auth: &AuthMethod) -> bool {
    match auth {
        AuthMethod::OAuth2Bearer { access_token, .. } => {
            contains_secret_or_affix(haystack, access_token.expose())
        }
        AuthMethod::Password { username, password } => {
            let pass = password.expose();
            if contains_secret_or_affix(haystack, pass) {
                return true;
            }
            if !pass.is_empty() {
                let pair = format!("{username}:{pass}");
                let b64 = base64::engine::general_purpose::STANDARD.encode(&pair);
                if contains_secret_or_affix(haystack, &b64) {
                    return true;
                }
                let b64_nopad = base64::engine::general_purpose::STANDARD_NO_PAD.encode(&pair);
                if contains_secret_or_affix(haystack, &b64_nopad) {
                    return true;
                }
            }
            false
        }
    }
}

fn contains_secret_or_affix(haystack: &str, secret: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    if haystack.contains(secret) {
        return true;
    }
    // Also detect long secrets truncated by the server or error preview read cap.
    let char_count = secret.chars().count();
    if char_count >= 16 {
        let prefix_end = secret
            .char_indices()
            .nth(16)
            .map_or(secret.len(), |(idx, _)| idx);
        if haystack.contains(&secret[..prefix_end]) {
            return true;
        }
        let suffix_start = secret
            .char_indices()
            .nth(char_count - 16)
            .map_or(0, |(idx, _)| idx);
        if haystack.contains(&secret[suffix_start..]) {
            return true;
        }
    }
    false
}

pub(crate) fn scrub_auth_headers(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut prev_is_word = false;

    while !rest.is_empty() {
        if !prev_is_word {
            if let Some(after) = strip_authorization_header(rest) {
                out.push_str("authorization: [REDACTED]");
                rest = after;
                prev_is_word = false;
                continue;
            }
            if let Some(after) = strip_scheme_token(rest, "bearer") {
                out.push_str("Bearer [REDACTED]");
                rest = after;
                prev_is_word = false;
                continue;
            }
            if let Some(after) = strip_scheme_token(rest, "basic") {
                out.push_str("Basic [REDACTED]");
                rest = after;
                prev_is_word = false;
                continue;
            }
        }
        let mut chars = rest.chars();
        if let Some(ch) = chars.next() {
            out.push(ch);
            prev_is_word = ch.is_ascii_alphanumeric() || ch == '_';
            rest = chars.as_str();
        }
    }
    out
}

fn strip_authorization_header(rest: &str) -> Option<&str> {
    let after_key = if let Some(after_q) = rest.strip_prefix('"') {
        let after_name = strip_prefix_ignore_ascii_case(after_q, "authorization")?;
        after_name
            .strip_prefix("\\\"")
            .or_else(|| after_name.strip_prefix('"'))?
    } else if let Some(after_q) = rest.strip_prefix('\'') {
        let after_name = strip_prefix_ignore_ascii_case(after_q, "authorization")?;
        after_name
            .strip_prefix("\\'")
            .or_else(|| after_name.strip_prefix('\''))?
    } else {
        let after_name = strip_prefix_ignore_ascii_case(rest, "authorization")?;
        after_name
            .strip_prefix("\\\"")
            .or_else(|| after_name.strip_prefix('"'))
            .or_else(|| after_name.strip_prefix("\\'"))
            .or_else(|| after_name.strip_prefix('\''))
            .unwrap_or(after_name)
    };
    let after_colon = after_key
        .trim_start_matches([' ', '\t'])
        .strip_prefix(':')?;
    Some(skip_header_value(after_colon))
}

fn skip_header_value(after_colon: &str) -> &str {
    let trimmed = after_colon.trim_start_matches([' ', '\t']);
    if let Some(after_quoted) = skip_quoted_value(trimmed) {
        return after_quoted;
    }
    for scheme in ["bearer", "basic"] {
        if let Some(after_scheme) = strip_prefix_ignore_ascii_case(trimmed, scheme)
            && after_scheme.starts_with([' ', '\t'])
            && let Some(after_quoted) =
                skip_quoted_value(after_scheme.trim_start_matches([' ', '\t']))
        {
            return after_quoted;
        }
    }
    let skip = trimmed
        .find(['\n', '\r', '"', '\'', '}', ',', ';'])
        .unwrap_or(trimmed.len());
    &trimmed[skip..]
}

fn strip_scheme_token<'a>(rest: &'a str, scheme: &str) -> Option<&'a str> {
    let after = strip_prefix_ignore_ascii_case(rest, scheme)?;
    if !after.starts_with(|c: char| c.is_ascii_whitespace()) {
        return None;
    }
    let trimmed = after.trim_start_matches(|c: char| c.is_ascii_whitespace());
    if let Some(after_quoted) = skip_quoted_value(trimmed) {
        return Some(after_quoted);
    }
    let skip = trimmed
        .find(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\'' | '}' | ',' | ';'))
        .unwrap_or(trimmed.len());
    Some(&trimmed[skip..])
}

fn skip_quoted_value(s: &str) -> Option<&str> {
    if let Some((quote, rest)) = s
        .strip_prefix('"')
        .map(|r| ('"', r))
        .or_else(|| s.strip_prefix('\'').map(|r| ('\'', r)))
    {
        return Some(consume_until_unescaped_quote(rest, quote));
    }
    if let Some((quote, rest)) = s
        .strip_prefix("\\\"")
        .map(|r| ('"', r))
        .or_else(|| s.strip_prefix("\\'").map(|r| ('\'', r)))
    {
        return Some(consume_until_escaped_quote(rest, quote));
    }
    None
}

fn consume_until_unescaped_quote(mut rest: &str, quote: char) -> &str {
    while let Some(ch) = rest.chars().next() {
        if matches!(ch, '\n' | '\r') {
            return rest;
        }
        rest = &rest[ch.len_utf8()..];
        if ch == '\\' {
            if let Some(escaped) = rest.chars().next() {
                if matches!(escaped, '\n' | '\r') {
                    return rest;
                }
                rest = &rest[escaped.len_utf8()..];
            }
            continue;
        }
        if ch == quote {
            return rest;
        }
    }
    ""
}

fn consume_until_escaped_quote(mut rest: &str, quote: char) -> &str {
    while let Some(ch) = rest.chars().next() {
        if matches!(ch, '\n' | '\r') || ch == quote {
            return rest;
        }
        if ch == '\\' {
            let after_bs = &rest[1..];
            if let Some(next_ch) = after_bs.chars().next() {
                if next_ch == quote {
                    return &after_bs[next_ch.len_utf8()..];
                }
                if next_ch == '\\' {
                    rest = &after_bs[1..];
                    continue;
                }
            }
        }
        rest = &rest[ch.len_utf8()..];
    }
    ""
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sanitize::SecretString;

    #[test]
    fn redacts_echoed_bearer_token_and_truncated_prefix() {
        let auth = AuthMethod::OAuth2Bearer {
            username: "alice@example.com".into(),
            access_token: SecretString::new("ya29.a0ARrdaM-super-secret-oauth-token-12345"),
        };
        let echoed =
            "HTTP 500 upstream error: rejected ya29.a0ARrdaM-super-secret-oauth-token-12345";
        let redacted = redact_http_error_preview(echoed, &auth, 4096);
        assert_eq!(redacted, "[response body redacted]");
        assert!(!redacted.contains("ya29"));

        // Truncated token prefix also triggers redaction.
        let truncated = "Upstream failed with ya29.a0ARrdaM-su...";
        assert_eq!(
            redact_http_error_preview(truncated, &auth, 4096),
            "[response body redacted]"
        );

        // Zero-width chars injected inside echoed token still trigger redaction.
        let smuggled = "bad ya29.a0ARrdaM-\u{200B}super-secret-oauth-token-12345";
        assert_eq!(
            redact_http_error_preview(smuggled, &auth, 4096),
            "[response body redacted]"
        );
    }

    #[test]
    fn redacts_echoed_basic_password_and_base64_credentials() {
        let auth = AuthMethod::Password {
            username: "alice@example.com".into(),
            password: SecretString::new("s3cr3t-app-pass!"),
        };
        let b64 =
            base64::engine::general_purpose::STANDARD.encode("alice@example.com:s3cr3t-app-pass!");

        let raw_pass = "proxy rejected password s3cr3t-app-pass! on backend";
        assert_eq!(
            redact_http_error_preview(raw_pass, &auth, 4096),
            "[response body redacted]"
        );

        let raw_b64 = format!("Invalid header value {b64}");
        assert_eq!(
            redact_http_error_preview(&raw_b64, &auth, 4096),
            "[response body redacted]"
        );
    }

    #[test]
    fn scrubs_generic_authorization_bearer_and_basic_headers() {
        let auth = AuthMethod::OAuth2Bearer {
            username: "alice@example.com".into(),
            access_token: SecretString::new("unrelated-active-token"),
        };
        let body = "Proxy error: Authorization: Bearer other-tok-99; details: basic Zm9vOmJhcg== and bearer xyz";
        let preview = redact_http_error_preview(body, &auth, 4096);
        assert!(!preview.contains("other-tok-99"));
        assert!(!preview.contains("Zm9vOmJhcg=="));
        assert!(!preview.contains("xyz"));
        assert!(preview.contains("[REDACTED]"));
    }

    #[test]
    fn scrubs_quoted_and_json_auth_headers_and_escaped_active_secrets() {
        let auth = AuthMethod::Password {
            username: "bob".into(),
            password: SecretString::new("p?ssw0rd"),
        };
        // Standard base64 of "bob:p?ssw0rd" is "Ym9iOnA/c3N3MHJk" (contains '/').
        for payload in [
            r#"{"Authorization":"Ym9iOnA\/c3N3MHJk"}"#,
            r#"{"Authorization":"\u0059m9iOnA\u002fc3N3MHJk"}"#,
            "error token=Ym9iOnA%2Fc3N3MHJk",
            "error token=Ym9iOnA&#x2F;c3N3MHJk",
        ] {
            assert_eq!(
                redact_http_error_preview(payload, &auth, 4096),
                "[response body redacted]",
                "failed to redact payload: {payload}"
            );
        }

        let html_auth = AuthMethod::Password {
            username: "bob".into(),
            password: SecretString::new("a&b<c>d"),
        };
        assert_eq!(
            redact_http_error_preview("bad pass a&amp;b&lt;c&gt;d", &html_auth, 4096),
            "[response body redacted]"
        );

        let unrelated = AuthMethod::OAuth2Bearer {
            username: "alice".into(),
            access_token: SecretString::new("unrelated-active-token"),
        };
        for payload in [
            r#"{"Authorization": "secret-val-1", "ok": 1}"#,
            r#"Authorization: "secret-val-2""#,
            r#"Authorization: Bearer "secret-val-3""#,
            r#"Bearer "secret-val-4" and Basic 'secret-val-5'"#,
            r#"{"msg":"Bearer \"secret-val-6\"","Proxy-Authorization":"secret-val-7"}"#,
        ] {
            let preview = redact_http_error_preview(payload, &unrelated, 4096);
            assert!(
                !preview.contains("secret-val-"),
                "leaked secret in preview for {payload}: {preview}"
            );
        }
    }
}
