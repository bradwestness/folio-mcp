//! Strict MCP tool argument extraction, length bounds, and aggregate body budgeting.

use serde_json::{Map, Value};

use crate::config::SafetyConfig;
use crate::error::{FolioError, Result};
use crate::sanitize::sanitize_single_line;

/// Maximum byte length for `account` identifier arguments.
pub(crate) const MAX_ACCOUNT_ARG_BYTES: usize = 512;
/// Maximum byte length for single-entity identifier arguments (`contact_id`, `list_id`).
pub(crate) const MAX_IDENTIFIER_ARG_BYTES: usize = 512;
/// Maximum byte length for CalDAV `calendar_id` URL/path arguments (matches `webdav::MAX_HREF_BYTES`).
pub(crate) const MAX_CALENDAR_ID_ARG_BYTES: usize = crate::webdav::MAX_HREF_BYTES;
/// Maximum byte length for search/filter/mailbox string arguments (`query`, `from`, `subject`, `mailbox`).
pub(crate) const MAX_QUERY_ARG_BYTES: usize = 1_024;
/// Maximum byte length for date/timestamp arguments (`since`, `start`, `end`).
pub(crate) const MAX_DATE_ARG_BYTES: usize = 64;
/// Maximum byte length for `thread_id` arguments (covers Gmail 64-bit `X-GM-THRID`,
/// macOS `Mail.app` `conversation_id`, and Windows Classic Outlook `ConversationID`).
pub(crate) const MAX_THREAD_ID_ARG_BYTES: usize = 128;

/// Aggregate character budget across all item bodies/notes in a multi-item read tool response.
pub(crate) const MULTI_ITEM_BODY_BUDGET_CHARS: usize = 64_000;
/// Minimum per-item body character allowance under multi-item budgeting.
const MIN_ITEM_BODY_CHARS: usize = 256;

/// Computes a bounded per-item body character limit for multi-item read tools so
/// `limit * max_body_chars` cannot produce multi-megabyte JSON-RPC frames.
#[must_use]
pub(crate) fn per_item_body_chars(max_body_chars: usize, limit: usize) -> usize {
    if limit <= 1 {
        return max_body_chars;
    }
    let budgeted = (MULTI_ITEM_BODY_BUDGET_CHARS / limit).max(MIN_ITEM_BODY_CHARS);
    max_body_chars.min(budgeted)
}

/// Ensures `args` is a JSON object and returns its key-value map.
pub(crate) fn expect_object(args: &Value) -> Result<&Map<String, Value>> {
    args.as_object()
        .ok_or_else(|| FolioError::InvalidArgument("tool 'arguments' must be a JSON object".into()))
}

/// Enforces `additionalProperties: false` by rejecting any key absent from `allowed`.
pub(crate) fn reject_unknown_keys(args: &Value, allowed: &[&str]) -> Result<()> {
    let obj = expect_object(args)?;
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            let safe_key = sanitize_single_line(key, 64);
            return Err(FolioError::InvalidArgument(format!(
                "unknown parameter '{safe_key}'"
            )));
        }
    }
    Ok(())
}

/// Extracts a required non-empty, length-bounded string parameter.
pub(crate) fn req_str<'a>(args: &'a Value, key: &str, max_bytes: usize) -> Result<&'a str> {
    let Some(raw) = expect_object(args)?.get(key) else {
        return Err(FolioError::InvalidArgument(format!(
            "missing required string '{key}'"
        )));
    };
    let Some(s) = raw.as_str() else {
        return Err(FolioError::InvalidArgument(format!(
            "'{key}' must be a string"
        )));
    };
    if s.len() > max_bytes {
        return Err(FolioError::InvalidArgument(format!(
            "'{key}' exceeds maximum length of {max_bytes} bytes"
        )));
    }
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(FolioError::InvalidArgument(format!(
            "missing required string '{key}'"
        )));
    }
    Ok(trimmed)
}

/// Extracts an optional, length-bounded string parameter, rejecting non-string non-null values.
pub(crate) fn opt_str<'a>(args: &'a Value, key: &str, max_bytes: usize) -> Result<Option<&'a str>> {
    match expect_object(args)?.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            if s.len() > max_bytes {
                return Err(FolioError::InvalidArgument(format!(
                    "'{key}' exceeds maximum length of {max_bytes} bytes"
                )));
            }
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed))
            }
        }
        Some(_) => Err(FolioError::InvalidArgument(format!(
            "'{key}' must be a string"
        ))),
    }
}

/// Extracts an optional boolean parameter (default `false`), rejecting non-boolean non-null values.
pub(crate) fn opt_bool(args: &Value, key: &str) -> Result<bool> {
    Ok(opt_bool_opt(args, key)?.unwrap_or(false))
}

/// Extracts an optional tri-state boolean parameter (`None` when absent or `null`), rejecting non-booleans.
pub(crate) fn opt_bool_opt(args: &Value, key: &str) -> Result<Option<bool>> {
    match expect_object(args)?.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(_) => Err(FolioError::InvalidArgument(format!(
            "'{key}' must be a boolean"
        ))),
    }
}

/// Extracts an optional positive integer `limit` parameter and clamps it to `1..=tool_max`.
///
/// Rejects `0`, negative numbers, floats, strings, booleans, arrays, and objects instead of
/// silently falling back to the default or coercing `0` up to `1`.
pub(crate) fn opt_limit(
    args: &Value,
    key: &str,
    safety: &SafetyConfig,
    tool_max: usize,
) -> Result<usize> {
    let max_allowed = tool_max.max(1);
    match expect_object(args)?.get(key) {
        None | Some(Value::Null) => Ok(safety.clamp_limit(None).min(max_allowed)),
        Some(Value::Number(num)) => {
            let Some(raw) = num.as_u64() else {
                return Err(FolioError::InvalidArgument(format!(
                    "'{key}' must be an integer >= 1"
                )));
            };
            if raw == 0 {
                return Err(FolioError::InvalidArgument(format!(
                    "'{key}' must be at least 1"
                )));
            }
            let requested = usize::try_from(raw).unwrap_or(usize::MAX);
            Ok(safety.clamp_limit(Some(requested)).min(max_allowed))
        }
        Some(_) => Err(FolioError::InvalidArgument(format!(
            "'{key}' must be an integer >= 1"
        ))),
    }
}

/// Extracts a required positive `u32` parameter (e.g. RFC 3501 non-zero IMAP UID).
pub(crate) fn req_nonzero_u32(args: &Value, key: &str) -> Result<u32> {
    let Some(raw_val) = expect_object(args)?.get(key) else {
        return Err(FolioError::InvalidArgument(format!(
            "missing required integer '{key}'"
        )));
    };
    let Some(raw) = raw_val.as_u64() else {
        return Err(FolioError::InvalidArgument(format!(
            "'{key}' must be an integer >= 1"
        )));
    };
    if raw == 0 {
        return Err(FolioError::InvalidArgument(format!(
            "'{key}' must be at least 1"
        )));
    }
    u32::try_from(raw)
        .map_err(|_| FolioError::InvalidArgument(format!("'{key}' is out of u32 range")))
}

/// Extracts a required bounded, control-character-free email thread/conversation ID.
///
/// Format-specific validation (non-zero numeric Gmail `X-GM-THRID`, numeric macOS `Mail.app`
/// `conversation_id`, or Windows Outlook `ConversationID`) is enforced by each mail backend.
pub(crate) fn req_thread_id<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    let trimmed = req_str(args, key, MAX_THREAD_ID_ARG_BYTES)?;
    let raw = expect_object(args)?
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or(trimmed);
    if raw.chars().any(char::is_control) {
        return Err(FolioError::InvalidArgument(format!(
            "'{key}' must not contain control characters"
        )));
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn reject_unknown_keys_and_non_objects() {
        assert!(reject_unknown_keys(&json!({"account": "work"}), &["account"]).is_ok());
        assert!(
            reject_unknown_keys(&json!({"account": "work", "folder": "Sent"}), &["account"])
                .is_err()
        );
        assert!(reject_unknown_keys(&json!("bad"), &[]).is_err());
        assert!(reject_unknown_keys(&json!([]), &[]).is_err());
    }

    #[test]
    fn typed_optionals_reject_wrong_types_and_bounds() {
        let safety = SafetyConfig::default();

        assert_eq!(opt_str(&json!({}), "q", 16).expect("absent"), None);
        assert_eq!(opt_str(&json!({"q": null}), "q", 16).expect("null"), None);
        assert!(opt_str(&json!({"q": 123}), "q", 16).is_err());
        assert!(opt_str(&json!({"q": ["a"]}), "q", 16).is_err());
        assert!(opt_str(&json!({"q": "x".repeat(17)}), "q", 16).is_err());

        assert!(!opt_bool(&json!({}), "flag").expect("absent"));
        assert!(!opt_bool(&json!({"flag": null}), "flag").expect("null"));
        assert!(opt_bool(&json!({"flag": true}), "flag").expect("true"));
        assert!(opt_bool(&json!({"flag": "true"}), "flag").is_err());
        assert!(opt_bool(&json!({"flag": 1}), "flag").is_err());

        assert_eq!(
            opt_limit(&json!({}), "limit", &safety, 100).expect("def"),
            25
        );
        assert_eq!(
            opt_limit(&json!({"limit": 10_000_000_000u64}), "limit", &safety, 50).expect("clamped"),
            50
        );
        assert!(opt_limit(&json!({"limit": 0}), "limit", &safety, 100).is_err());
        assert!(opt_limit(&json!({"limit": -5}), "limit", &safety, 100).is_err());
        assert!(opt_limit(&json!({"limit": 1.5}), "limit", &safety, 100).is_err());
        assert!(opt_limit(&json!({"limit": "10"}), "limit", &safety, 100).is_err());

        assert_eq!(
            req_nonzero_u32(&json!({"uid": 42}), "uid").expect("uid"),
            42
        );
        assert!(req_nonzero_u32(&json!({"uid": 0}), "uid").is_err());
        assert!(req_nonzero_u32(&json!({"uid": -1}), "uid").is_err());
        assert!(req_nonzero_u32(&json!({"uid": u64::from(u32::MAX) + 1}), "uid").is_err());

        assert_eq!(
            req_thread_id(&json!({"thread_id": "18446744073709551615"}), "thread_id")
                .expect("u64 max"),
            "18446744073709551615"
        );
        assert_eq!(
            req_thread_id(
                &json!({"thread_id": "5B8E9A1234C567890ABCDEF123456789"}),
                "thread_id"
            )
            .expect("outlook hex conversation id"),
            "5B8E9A1234C567890ABCDEF123456789"
        );
        assert_eq!(
            req_thread_id(&json!({"thread_id": "CONV-WIN-1"}), "thread_id")
                .expect("outlook alphanumeric conversation id"),
            "CONV-WIN-1"
        );
        assert!(req_thread_id(&json!({"thread_id": "   "}), "thread_id").is_err());
        assert!(req_thread_id(&json!({"thread_id": "CONV\r\n1"}), "thread_id").is_err());
        assert!(req_thread_id(&json!({"thread_id": "CONV-1\r\n"}), "thread_id").is_err());
        assert!(req_thread_id(&json!({"thread_id": "CONV\0ID"}), "thread_id").is_err());
        assert!(req_thread_id(&json!({"thread_id": "a".repeat(129)}), "thread_id").is_err());
    }

    #[test]
    fn per_item_body_chars_caps_aggregate_output() {
        assert_eq!(per_item_body_chars(16_000, 1), 16_000);
        assert_eq!(per_item_body_chars(64_000, 100), 640);
        assert_eq!(per_item_body_chars(64_000, 50), 1_280);
        assert_eq!(per_item_body_chars(16_000, 25), 2_560);
        assert_eq!(per_item_body_chars(500, 100), 500);
    }
}
