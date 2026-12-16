//! HTTP request routing and Streamable HTTP MCP JSON-RPC dispatch.

use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use serde_json::{Value, json};

use crate::accounts::AccountManager;
use crate::mcp::http_config::{HEALTHZ_PATH, HttpServerConfig};
use crate::mcp::http_security::{
    accepts_json, is_json_content_type, validate_host_header, validate_origin_absent,
    validate_protocol_version_header, verify_bearer_auth,
};
use crate::mcp::response::json_rpc_error;
use crate::mcp::{
    MAX_MCP_LINE_BYTES, MAX_MCP_RESPONSE_BYTES, MAX_MCP_RESPONSE_PAYLOAD_BYTES, SERVER_NAME,
    SERVER_VERSION, SUPPORTED_PROTOCOL_VERSIONS, handle_line,
};

/// Maximum time allowed to read a bounded HTTP request body.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum execution time for a single JSON-RPC request over HTTP.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Routes and handles a single Streamable HTTP MCP or `/healthz` request.
pub(crate) async fn handle_http_request(
    req: Request<Incoming>,
    manager: &AccountManager,
    config: &HttpServerConfig,
) -> Response<Full<Bytes>> {
    if req.uri().authority().is_some() {
        return json_status_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "Bad Request: origin-form request target required" }),
        );
    }
    if !validate_origin_absent(req.headers()) {
        return json_status_response(
            StatusCode::FORBIDDEN,
            &json!({ "error": "Forbidden: cross-origin requests are not allowed" }),
        );
    }
    if !validate_host_header(req.headers(), &config.allowed_hosts) {
        return json_status_response(
            StatusCode::FORBIDDEN,
            &json!({ "error": "Forbidden: invalid Host header" }),
        );
    }

    let path = req.uri().path();
    if path == HEALTHZ_PATH {
        return handle_healthz(req.method());
    }
    if path != config.path {
        return json_status_response(StatusCode::NOT_FOUND, &json!({ "error": "Not found" }));
    }

    if !verify_bearer_auth(req.headers(), config.bearer_token.as_ref()) {
        let mut resp = json_status_response(
            StatusCode::UNAUTHORIZED,
            &json!({ "error": "Unauthorized" }),
        );
        resp.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"folio-mcp\""),
        );
        return resp;
    }

    if req.method() != Method::POST {
        let mut resp = json_status_response(
            StatusCode::METHOD_NOT_ALLOWED,
            &json!({ "error": "Method not allowed; use POST for Streamable HTTP MCP requests" }),
        );
        resp.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        return resp;
    }

    handle_mcp_post(req, manager).await
}

fn handle_healthz(method: &Method) -> Response<Full<Bytes>> {
    if method == Method::GET {
        return json_status_response(
            StatusCode::OK,
            &json!({
                "status": "ok",
                "service": SERVER_NAME,
                "version": SERVER_VERSION
            }),
        );
    }
    if method == Method::HEAD {
        return build_response(
            StatusCode::OK,
            Some("application/json; charset=utf-8"),
            Bytes::new(),
        );
    }
    let mut resp = json_status_response(
        StatusCode::METHOD_NOT_ALLOWED,
        &json!({ "error": "Method not allowed" }),
    );
    resp.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
    resp
}

async fn handle_mcp_post(
    req: Request<Incoming>,
    manager: &AccountManager,
) -> Response<Full<Bytes>> {
    if !is_json_content_type(req.headers()) {
        return json_status_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            &json!({ "error": "Content-Type must be application/json" }),
        );
    }
    if !accepts_json(req.headers()) {
        return json_status_response(
            StatusCode::NOT_ACCEPTABLE,
            &json!({ "error": "Accept header must permit application/json" }),
        );
    }
    if !validate_protocol_version_header(req.headers(), SUPPORTED_PROTOCOL_VERSIONS) {
        return json_status_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "Unsupported MCP-Protocol-Version header" }),
        );
    }
    if let Some(len_hdr) = req.headers().get(header::CONTENT_LENGTH)
        && let Ok(len_str) = len_hdr.to_str()
        && let Ok(len) = len_str.trim().parse::<usize>()
        && len > MAX_MCP_LINE_BYTES
    {
        return payload_too_large_response();
    }

    let raw_body = match read_bounded_body(req.into_body()).await {
        Ok(bytes) => bytes,
        Err(resp) => return resp,
    };

    let Ok(body_str) = std::str::from_utf8(&raw_body) else {
        return json_status_response(
            StatusCode::BAD_REQUEST,
            &json_rpc_error(&Value::Null, -32700, "Parse error: invalid UTF-8 payload"),
        );
    };
    let trimmed = body_str.trim();
    if trimmed.is_empty() {
        return json_status_response(
            StatusCode::BAD_REQUEST,
            &json_rpc_error(&Value::Null, -32700, "Parse error: empty request body"),
        );
    }

    let Ok(maybe_reply) =
        tokio::time::timeout(REQUEST_TIMEOUT, handle_line(manager, trimmed)).await
    else {
        return json_status_response(
            StatusCode::GATEWAY_TIMEOUT,
            &json_rpc_error(&Value::Null, -32603, "Request timed out"),
        );
    };

    let Some(reply) = maybe_reply else {
        return build_response(StatusCode::ACCEPTED, None, Bytes::new());
    };

    let Ok(encoded) = serde_json::to_vec(&reply) else {
        return json_status_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json_rpc_error(
                &Value::Null,
                -32603,
                "Internal error: failed to encode response",
            ),
        );
    };
    if encoded.len() > MAX_MCP_RESPONSE_PAYLOAD_BYTES {
        return json_status_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json_rpc_error(
                &Value::Null,
                -32603,
                &format!("MCP outbound response exceeded {MAX_MCP_RESPONSE_BYTES}-byte limit"),
            ),
        );
    }

    let status = if is_bad_request_rpc_error(&reply) {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    build_response(
        status,
        Some("application/json; charset=utf-8"),
        Bytes::from(encoded),
    )
}

async fn read_bounded_body(body: Incoming) -> std::result::Result<Bytes, Response<Full<Bytes>>> {
    let limited = Limited::new(body, MAX_MCP_LINE_BYTES);
    let collected = match tokio::time::timeout(BODY_READ_TIMEOUT, limited.collect()).await {
        Ok(Ok(collected)) => collected,
        Ok(Err(err)) => {
            if err.downcast_ref::<LengthLimitError>().is_some() {
                return Err(payload_too_large_response());
            }
            return Err(json_status_response(
                StatusCode::BAD_REQUEST,
                &json_rpc_error(
                    &Value::Null,
                    -32700,
                    "Parse error: failed to read request body",
                ),
            ));
        }
        Err(_) => {
            return Err(json_status_response(
                StatusCode::REQUEST_TIMEOUT,
                &json_rpc_error(&Value::Null, -32600, "Request body read timed out"),
            ));
        }
    };
    Ok(collected.to_bytes())
}

fn payload_too_large_response() -> Response<Full<Bytes>> {
    json_status_response(
        StatusCode::PAYLOAD_TOO_LARGE,
        &json_rpc_error(
            &Value::Null,
            -32600,
            &format!("Request exceeds maximum {MAX_MCP_LINE_BYTES}-byte frame size"),
        ),
    )
}

fn is_bad_request_rpc_error(reply: &Value) -> bool {
    reply
        .as_object()
        .and_then(|obj| obj.get("error"))
        .and_then(Value::as_object)
        .and_then(|err| err.get("code"))
        .and_then(Value::as_i64)
        .is_some_and(|code| code == -32700 || code == -32600)
}

fn json_status_response(status: StatusCode, value: &Value) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(value).map_or_else(|_| Bytes::from_static(b"{}"), Bytes::from);
    build_response(status, Some("application/json; charset=utf-8"), bytes)
}

fn build_response(
    status: StatusCode,
    content_type: Option<&'static str>,
    body: Bytes,
) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(body));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    if let Some(ct) = content_type {
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}
