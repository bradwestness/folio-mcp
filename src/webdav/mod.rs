//! Shared WebDAV (CalDAV / CardDAV) HTTP transport, URL validation, and XML helpers.

pub(crate) mod content_line;
mod redact;
mod xml;

use std::time::Duration;

use reqwest::{Client, Method, RequestBuilder, StatusCode};
use url::Url;

use self::redact::redact_http_error_preview;
pub(crate) use self::redact::scrub_auth_headers;
use crate::error::{FolioError, Result};
use crate::model::{AuthMethod, HttpEndpoint};

pub use self::xml::{DavResponse, parse_multistatus, xml_escape};

const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_HTTP_REDIRECTS: usize = 5;
const MAX_ERROR_PREVIEW_BYTES: usize = 4 * 1024;
/// Maximum allowed WebDAV `multistatus` XML response size (16 MiB).
pub const MAX_DAV_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum allowed single-resource CalDAV or Tasks HTTP response size (1 MiB).
pub const MAX_RESOURCE_RESPONSE_BYTES: usize = 1024 * 1024;
/// Maximum allowed input or resolved WebDAV `<href>` URL length in bytes (2 KiB).
pub const MAX_HREF_BYTES: usize = 2_048;
const USER_AGENT: &str = concat!("folio-mcp/", env!("CARGO_PKG_VERSION"));

/// Builds a shared `reqwest::Client` using pure-Rust `rustls` with a strict same-origin,
/// same-scheme, no-userinfo redirect policy.
pub fn build_http_client() -> Result<Client> {
    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_HTTP_REDIRECTS {
            return attempt.error("too many HTTP redirects");
        }
        let Some(initial) = attempt.previous().first() else {
            return attempt.error("missing initial URL for HTTP redirect");
        };
        let next = attempt.url();
        if !matches!(next.scheme(), "http" | "https")
            || next.scheme() != initial.scheme()
            || next.host() != initial.host()
            || next.port_or_known_default() != initial.port_or_known_default()
        {
            return attempt.error("refusing cross-origin or scheme-changing HTTP redirect");
        }
        if !next.username().is_empty() || next.password().is_some() {
            return attempt.error("refusing HTTP redirect with embedded credentials");
        }
        attempt.follow()
    });
    Client::builder()
        .timeout(HTTP_TIMEOUT)
        .user_agent(USER_AGENT)
        .redirect(redirect_policy)
        .build()
        .map_err(|err| FolioError::Protocol(format!("failed to initialize HTTP client: {err}")))
}

/// Streams an HTTP response body into UTF-8 text, failing if it exceeds `max_bytes`.
pub async fn read_bounded_text(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<String> {
    if resp
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(FolioError::Protocol(format!(
            "{label} response exceeded {max_bytes} byte limit"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| FolioError::Protocol(format!("failed to read {label} response: {err}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(FolioError::Protocol(format!(
                "{label} response exceeded {max_bytes} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(buf)
        .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned()))
}

/// Converts a non-2xx HTTP response into a [`FolioError::Protocol`] while redacting auth
/// failure bodies (`401`/`403`/`407`), scrubbing any echoed credentials or `Authorization`
/// headers on all error statuses, and capping/sanitizing previews.
pub async fn read_http_error(
    op: &str,
    auth: &AuthMethod,
    mut resp: reqwest::Response,
) -> FolioError {
    let status = resp.status();
    if matches!(status.as_u16(), 401 | 403 | 407) {
        return FolioError::Protocol(format!(
            "{op} failed: HTTP {status} (authentication/authorization rejected)"
        ));
    }
    let mut buf = Vec::new();
    while buf.len() < MAX_ERROR_PREVIEW_BYTES {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = MAX_ERROR_PREVIEW_BYTES - buf.len();
                buf.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
            }
            _ => break,
        }
    }
    let preview = redact_http_error_preview(
        &String::from_utf8_lossy(&buf),
        auth,
        MAX_ERROR_PREVIEW_BYTES,
    );
    if preview.is_empty() {
        FolioError::Protocol(format!("{op} returned HTTP {status}"))
    } else {
        FolioError::Protocol(format!("{op} returned HTTP {status}: {preview}"))
    }
}

/// Sanitizes, redacts active credentials / auth headers, and bounds an untrusted remote
/// parse error detail (such as `quick_xml` or `serde_json` errors that may reflect raw
/// XML tag names or JSON string values) to a single line of at most 240 characters.
pub(crate) fn redact_parse_error(raw: &str, auth: &AuthMethod) -> String {
    let bounded = crate::sanitize::sanitize_text(raw, MAX_ERROR_PREVIEW_BYTES);
    redact_http_error_preview(&bounded, auth, MAX_ERROR_PREVIEW_BYTES)
}

/// Applies Bearer OAuth2 or HTTP Basic auth from `auth` to a `RequestBuilder`.
pub fn apply_auth(builder: RequestBuilder, auth: &AuthMethod) -> RequestBuilder {
    match auth {
        AuthMethod::OAuth2Bearer { access_token, .. } => builder.bearer_auth(access_token.expose()),
        AuthMethod::Password { username, password } => {
            builder.basic_auth(username, Some(password.expose()))
        }
    }
}

/// Outcome of a bounded WebDAV XML request preserving HTTP status on non-2xx/207 responses.
pub enum DavXmlOutcome {
    /// Server returned 2xx or 207 Multi-Status; carries parsed entries and raw byte count.
    Ok {
        /// Parsed `<response>` entries.
        responses: Vec<DavResponse>,
        /// Raw response body size in bytes.
        raw_bytes: usize,
    },
    /// Server returned a non-2xx/207 HTTP status code.
    HttpError {
        /// HTTP status code returned by the server.
        status: StatusCode,
        /// Redacted, user-facing protocol error.
        error: FolioError,
    },
}

/// Executes a WebDAV `PROPFIND` or `REPORT` XML request with an explicit response byte cap,
/// returning HTTP error status separately so callers can selectively fall back only on
/// unsupported-query statuses (`400`/`405`/`415`/`422`/`501`).
pub async fn send_dav_xml_bounded(
    client: &Client,
    endpoint: &HttpEndpoint,
    url: &str,
    method_name: &str,
    depth: &str,
    xml_body: &str,
    max_bytes: usize,
) -> Result<DavXmlOutcome> {
    let method = Method::from_bytes(method_name.as_bytes()).map_err(|err| {
        FolioError::Protocol(format!("invalid DAV method '{method_name}': {err}"))
    })?;

    let req = apply_auth(client.request(method, url), &endpoint.auth)
        .header("Depth", depth)
        .header("Content-Type", "application/xml; charset=utf-8")
        .body(xml_body.to_string());

    let resp = req.send().await.map_err(|err| {
        FolioError::Protocol(format!("WebDAV {method_name} request failed: {err}"))
    })?;

    let status = resp.status();
    if !status.is_success() && status.as_u16() != 207 {
        let error = read_http_error(&format!("WebDAV {method_name}"), &endpoint.auth, resp).await;
        return Ok(DavXmlOutcome::HttpError { status, error });
    }
    let text = read_bounded_text(resp, max_bytes, "WebDAV").await?;
    let raw_bytes = text.len();
    let responses = self::xml::parse_multistatus_for_auth(&text, &endpoint.auth)?;
    Ok(DavXmlOutcome::Ok {
        responses,
        raw_bytes,
    })
}

/// Executes a WebDAV `PROPFIND` or `REPORT` XML request and returns the parsed responses.
pub async fn send_dav_xml(
    client: &Client,
    endpoint: &HttpEndpoint,
    url: &str,
    method_name: &str,
    depth: &str,
    xml_body: &str,
) -> Result<Vec<DavResponse>> {
    match send_dav_xml_bounded(
        client,
        endpoint,
        url,
        method_name,
        depth,
        xml_body,
        MAX_DAV_RESPONSE_BYTES,
    )
    .await?
    {
        DavXmlOutcome::Ok { responses, .. } => Ok(responses),
        DavXmlOutcome::HttpError { error, .. } => Err(error),
    }
}

/// Resolves a server-returned or caller-provided `<href>` against `base_url`,
/// enforcing strict same-origin matching (scheme, host, port), bounded URL lengths
/// ([`MAX_HREF_BYTES`]), and forbidding embedded userinfo.
pub fn resolve_href(base_url: &str, href: &str) -> Result<String> {
    let base = Url::parse(base_url)
        .map_err(|err| FolioError::Parse(format!("invalid base URL: {err}")))?;
    if !matches!(base.scheme(), "http" | "https") {
        return Err(FolioError::InvalidArgument(
            "base URL must use http or https scheme".into(),
        ));
    }
    let trimmed = href.trim();
    if trimmed.len() > MAX_HREF_BYTES {
        return Err(FolioError::InvalidArgument(format!(
            "href exceeds maximum length of {MAX_HREF_BYTES} bytes"
        )));
    }
    let joined = base.join(trimmed).map_err(|err| {
        let safe_href = crate::sanitize::sanitize_single_line(trimmed, 128);
        FolioError::InvalidArgument(format!("invalid href '{safe_href}': {err}"))
    })?;
    if joined.as_str().len() > MAX_HREF_BYTES {
        return Err(FolioError::InvalidArgument(format!(
            "resolved URL exceeds maximum length of {MAX_HREF_BYTES} bytes"
        )));
    }

    if !matches!(joined.scheme(), "http" | "https")
        || joined.scheme() != base.scheme()
        || joined.host() != base.host()
        || joined.port_or_known_default() != base.port_or_known_default()
    {
        return Err(FolioError::InvalidArgument(
            "target URL must share the same scheme, host, and port as the account endpoint".into(),
        ));
    }
    if !joined.username().is_empty() || joined.password().is_some() {
        return Err(FolioError::InvalidArgument(
            "target URL must not contain embedded credentials".into(),
        ));
    }
    Ok(joined.into())
}

/// Validates a single URL path segment (such as a Google Tasks ID or CalDAV/CardDAV filename)
/// against path traversal, query/fragment injection, and control characters.
pub fn validate_path_segment(raw: &str, label: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#'))
    {
        let safe = crate::sanitize::sanitize_single_line(trimmed, 128);
        return Err(FolioError::InvalidArgument(format!(
            "invalid {label}: '{safe}'"
        )));
    }
    Ok(trimmed.to_string())
}

/// Appends validated single path segments onto a collection/API URL using RFC 3986 path encoding.
///
/// Rejects collection URLs carrying `?query`, `#fragment`, or embedded credentials so callers
/// cannot bypass path-segment boundaries (e.g. turning `DELETE /cal/primary/#/evt.ics` into
/// `DELETE /cal/primary/`).
pub fn append_path_segments(base_url: &str, segments: &[&str]) -> Result<String> {
    let mut url = Url::parse(base_url)
        .map_err(|err| FolioError::InvalidArgument(format!("invalid base URL: {err}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(FolioError::InvalidArgument(
            "target URL must use http or https scheme".into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(FolioError::InvalidArgument(
            "target URL must not contain embedded credentials".into(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(FolioError::InvalidArgument(
            "target collection URL must not contain query or fragment components".into(),
        ));
    }

    let validated: Vec<String> = segments
        .iter()
        .map(|seg| validate_path_segment(seg, "path segment"))
        .collect::<Result<_>>()?;

    {
        let mut path_segs = url.path_segments_mut().map_err(|()| {
            FolioError::InvalidArgument("target URL cannot accept path segments".into())
        })?;
        path_segs.pop_if_empty();
        for seg in &validated {
            path_segs.push(seg);
        }
    }

    Ok(url.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_relative_and_absolute_hrefs() {
        assert_eq!(
            resolve_href(
                "https://dav.example.com/dav/calendars/",
                "/dav/calendars/work/"
            )
            .expect("resolve"),
            "https://dav.example.com/dav/calendars/work/"
        );
        assert_eq!(
            resolve_href("https://dav.example.com/dav/", "addressbooks/default/").expect("resolve"),
            "https://dav.example.com/dav/addressbooks/default/"
        );
    }

    #[test]
    fn resolve_href_rejects_cross_origin_downgrade_and_userinfo() {
        let base = "https://dav.example.com/dav/calendars/";
        assert!(resolve_href(base, "https://attacker.example/exfil").is_err());
        assert!(resolve_href(base, "//attacker.example/exfil").is_err());
        assert!(resolve_href(base, "http://dav.example.com/dav/calendars/").is_err());
        assert!(resolve_href(base, "https://dav.example.com:8443/dav/").is_err());
        assert!(resolve_href(base, "https://user:pass@dav.example.com/dav/").is_err());
        assert!(resolve_href(base, "file:///etc/passwd").is_err());
    }

    #[test]
    fn resolve_href_bounds_input_and_expanded_length_and_sanitizes_errors() {
        let base = "https://dav.example.com/dav/calendars/";

        // Oversized ASCII href rejected before URL join.
        let oversized = format!("/dav/{}", "a".repeat(MAX_HREF_BYTES));
        assert!(resolve_href(base, &oversized).is_err());

        // Under-limit UTF-8 href whose percent-encoding expands past MAX_HREF_BYTES is rejected.
        let expanded = format!("/dav/{}", "é".repeat(MAX_HREF_BYTES / 4));
        assert!(expanded.len() <= MAX_HREF_BYTES);
        assert!(resolve_href(base, &expanded).is_err());

        // Malformed href error message must sanitize control/bidi/tag chars and truncate length.
        let malicious = format!(
            "http://[::1]:badport/{}\u{E0049}\u{202E}\u{200B}\n{}",
            "x".repeat(300),
            "y".repeat(300)
        );
        let err = resolve_href(base, &malicious)
            .expect_err("malformed href must fail")
            .to_string();
        assert!(!err.contains('\u{E0049}'));
        assert!(!err.contains('\u{202E}'));
        assert!(!err.contains('\u{200B}'));
        assert!(!err.contains('\n'));
        assert!(err.len() < 256, "error message unexpectedly long: {err}");
    }

    #[test]
    fn append_path_segments_rejects_query_fragment_and_traversal_and_preserves_at() {
        assert_eq!(
            append_path_segments(
                "https://dav.example.com/cal/primary/",
                &["550e8400@folio-mcp.ics"]
            )
            .expect("append caldav"),
            "https://dav.example.com/cal/primary/550e8400@folio-mcp.ics"
        );
        assert_eq!(
            append_path_segments(
                "https://tasks.googleapis.com/tasks/v1",
                &["lists", "@default", "tasks"]
            )
            .expect("append google tasks"),
            "https://tasks.googleapis.com/tasks/v1/lists/@default/tasks"
        );
        assert!(append_path_segments("https://dav.example.com/cal/primary/#", &["a.ics"]).is_err());
        assert!(
            append_path_segments("https://dav.example.com/cal/primary/?x=1", &["a.ics"]).is_err()
        );
        assert!(append_path_segments("https://dav.example.com/cal/primary/", &[".."]).is_err());
        assert!(append_path_segments("https://dav.example.com/cal/primary/", &["."]).is_err());
    }
}
