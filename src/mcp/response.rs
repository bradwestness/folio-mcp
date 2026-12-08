//! Outbound MCP / JSON-RPC 2.0 response builders, error redaction, and frame-size bounds.

use serde_json::{Value, json};

use crate::mcp::{MAX_MCP_RESPONSE_BYTES, MAX_MCP_RESPONSE_PAYLOAD_BYTES};
use crate::sanitize::{sanitize_single_line, sanitize_text};
use crate::webdav::scrub_auth_headers;

/// Maximum raw UTF-8 byte length for a JSON-RPC string `id`.
pub(crate) const MAX_REQUEST_ID_BYTES: usize = 256;
/// Worst-case JSON-encoded byte length of any valid request ID (`"` + 6 bytes per ASCII control
/// character + `"`).
pub(crate) const MAX_ENCODED_REQUEST_ID_BYTES: usize = 2 + MAX_REQUEST_ID_BYTES * 6;
/// Upper bound on raw error characters scanned before auth-header scrubbing and truncation.
const MAX_MCP_ERROR_SCAN_CHARS: usize = 4_096;
/// Maximum character length for any outbound MCP JSON-RPC or tool error message.
const MAX_MCP_ERROR_CHARS: usize = 512;

/// Returns `true` if `value` is a valid MCP / JSON-RPC 2.0 scalar request ID (string or integer).
pub(crate) fn is_valid_request_id(value: &Value) -> bool {
    match value {
        Value::String(s) => s.len() <= MAX_REQUEST_ID_BYTES,
        Value::Number(n) => n.is_i64() || n.is_u64(),
        _ => false,
    }
}

/// Sanitizes, scrubs auth headers (`Authorization`/`Bearer`/`Basic`), strips control and invisible
/// format characters, and caps outbound MCP error text length.
pub(crate) fn sanitize_mcp_error(raw: &str) -> String {
    let pre_sanitized = sanitize_text(raw, MAX_MCP_ERROR_SCAN_CHARS);
    let scrubbed = scrub_auth_headers(&pre_sanitized);
    sanitize_single_line(&scrubbed, MAX_MCP_ERROR_CHARS)
}

/// Builds a successful JSON-RPC 2.0 response object.
pub(crate) fn json_rpc_ok(id: &Value, result: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

/// Builds a JSON-RPC 2.0 error response with a sanitized, redacted, length-bounded message.
pub(crate) fn json_rpc_error(id: &Value, code: i32, message: &str) -> Value {
    let safe_message = sanitize_mcp_error(message);
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": safe_message
        }
    })
}

/// Builds an MCP `tools/call` success response bounded strictly to [`MAX_MCP_RESPONSE_BYTES`].
///
/// Uses compact JSON for large payloads and degrades to a bounded `isError: true` response if the
/// combined `content[0].text` + `structuredContent` frame would still exceed the ceiling.
pub(crate) fn build_tool_success_response(id: &Value, payload: &Value) -> Value {
    let Ok(compact) = serde_json::to_string(payload) else {
        return build_tool_error_response(id, "failed to serialize tool response");
    };
    if compact.len() > MAX_MCP_RESPONSE_PAYLOAD_BYTES {
        return build_tool_error_response(
            id,
            &format!(
                "tool output exceeded maximum {MAX_MCP_RESPONSE_BYTES}-byte MCP response limit; lower 'limit' or narrow the query"
            ),
        );
    }

    let used_pretty = compact.len() <= MAX_MCP_RESPONSE_PAYLOAD_BYTES / 4;
    let text = if used_pretty {
        serde_json::to_string_pretty(payload).unwrap_or_else(|_| compact.clone())
    } else {
        compact.clone()
    };

    let response = json_rpc_ok(
        id,
        &json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": payload,
            "isError": false
        }),
    );

    if serde_json::to_string(&response)
        .is_ok_and(|encoded| encoded.len() <= MAX_MCP_RESPONSE_PAYLOAD_BYTES)
    {
        return response;
    }

    if used_pretty {
        let compact_response = json_rpc_ok(
            id,
            &json!({
                "content": [{ "type": "text", "text": compact }],
                "structuredContent": payload,
                "isError": false
            }),
        );
        if serde_json::to_string(&compact_response)
            .is_ok_and(|encoded| encoded.len() <= MAX_MCP_RESPONSE_PAYLOAD_BYTES)
        {
            return compact_response;
        }
    }

    build_tool_error_response(
        id,
        &format!(
            "tool output exceeded maximum {MAX_MCP_RESPONSE_BYTES}-byte MCP response limit; lower 'limit' or narrow the query"
        ),
    )
}

/// Builds a sanitized, bounded MCP `tools/call` error response (`isError: true`).
pub(crate) fn build_tool_error_response(id: &Value, detail: &str) -> Value {
    let safe_message = sanitize_mcp_error(&format!("Error: {detail}"));
    json_rpc_ok(
        id,
        &json!({
            "content": [{ "type": "text", "text": safe_message }],
            "isError": true
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_mcp_error_scrubs_auth_invisible_chars_and_bounds_length() {
        let raw = format!(
            "SMTP rejected Auth\u{200B}orization: Bearer secret-tok-123 and Basic dXNlcjpwYXNz \u{E0049}\u{202E}\x1B[31m\n{}",
            "x".repeat(2_000)
        );
        let safe = sanitize_mcp_error(&raw);
        assert!(!safe.contains("secret-tok-123"));
        assert!(!safe.contains("dXNlcjpwYXNz"));
        assert!(!safe.contains('\u{200B}'));
        assert!(!safe.contains('\u{E0049}'));
        assert!(!safe.contains('\u{202E}'));
        assert!(!safe.contains('\x1B'));
        assert!(!safe.contains('\n'));
        assert!(safe.contains("[REDACTED]"));
        assert!(safe.chars().count() < MAX_MCP_ERROR_CHARS + 64);
    }

    #[test]
    fn build_tool_success_response_enforces_response_byte_ceiling() {
        let medium = json!({ "data": "a".repeat(300_000) });
        let ok_resp = build_tool_success_response(&json!(1), &medium);
        assert_eq!(ok_resp["result"]["isError"], false);
        let encoded_ok = serde_json::to_string(&ok_resp).expect("serialize ok");
        assert!(encoded_ok.len() <= MAX_MCP_RESPONSE_PAYLOAD_BYTES);

        let huge = json!({ "data": "b".repeat(700_000) });
        let err_resp = build_tool_success_response(&json!(2), &huge);
        assert_eq!(err_resp["result"]["isError"], true);
        let encoded_err = serde_json::to_string(&err_resp).expect("serialize err");
        assert!(encoded_err.len() < 1_024);
        assert!(
            err_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("")
                .contains("lower 'limit'")
        );
    }

    #[test]
    fn escaped_request_id_and_response_newline_respect_payload_ceiling() {
        let ctrl_id = Value::String("\u{0001}".repeat(MAX_REQUEST_ID_BYTES));
        let backslash_id = Value::String("\\".repeat(MAX_REQUEST_ID_BYTES));
        assert!(is_valid_request_id(&ctrl_id));
        assert!(is_valid_request_id(&backslash_id));
        assert!(
            serde_json::to_string(&ctrl_id)
                .expect("serialize ctrl id")
                .len()
                <= MAX_ENCODED_REQUEST_ID_BYTES
        );
        assert!(
            serde_json::to_string(&backslash_id)
                .expect("serialize backslash id")
                .len()
                <= MAX_ENCODED_REQUEST_ID_BYTES
        );

        // Probe the exact 1-byte boundary so response + trailing '\n' never exceeds MAX_MCP_RESPONSE_BYTES.
        let base_resp = build_tool_success_response(&json!(1), &json!({ "data": "" }));
        let base_compact_len = serde_json::to_string(&json_rpc_ok(
            &json!(1),
            &json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&json!({ "data": "" })).expect("compact") }],
                "structuredContent": { "data": "" },
                "isError": false
            }),
        ))
        .expect("serialize")
        .len();
        assert_eq!(base_resp["result"]["isError"], false);

        // Each 'a' adds 2 bytes (once in content[0].text and once in structuredContent).
        let delta = (MAX_MCP_RESPONSE_BYTES - base_compact_len) / 2;
        for extra in 0..=4 {
            let payload = json!({ "data": "a".repeat(delta + extra) });
            let resp = build_tool_success_response(&json!(1), &payload);
            let encoded = serde_json::to_string(&resp).expect("serialize bounded");
            assert!(
                encoded.len() < MAX_MCP_RESPONSE_BYTES,
                "extra={extra} exceeded wire frame ceiling: {} >= {MAX_MCP_RESPONSE_BYTES}",
                encoded.len()
            );
        }
    }
}
