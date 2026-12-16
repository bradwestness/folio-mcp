//! HTTP header security guards for the localhost Streamable HTTP MCP transport.

use std::net::IpAddr;

use http::{HeaderMap, header};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::sanitize::SecretString;

/// Returns `true` when no `Origin` header is present (blocks browser CSRF / DNS rebinding).
#[must_use]
pub fn validate_origin_absent(headers: &HeaderMap) -> bool {
    !headers.contains_key(header::ORIGIN)
}

/// Validates that the request carries a single `Host` header targeting loopback or an explicit
/// `allowed_hosts` entry (DNS-rebinding defense).
#[must_use]
pub fn validate_host_header(headers: &HeaderMap, allowed_hosts: &[String]) -> bool {
    let mut host_values = headers.get_all(header::HOST).iter();
    let Some(first) = host_values.next() else {
        return false;
    };
    if host_values.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    let Some(host) = extract_host_from_header(raw) else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && ip.is_loopback()
    {
        return true;
    }
    allowed_hosts
        .iter()
        .any(|allowed| host.eq_ignore_ascii_case(allowed))
}

fn extract_host_from_header(raw: &str) -> Option<&str> {
    if raw.is_empty()
        || raw.len() > 265
        || raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '@' | '?' | '#'))
    {
        return None;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let (ipv6, tail) = rest.split_once(']')?;
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        if !tail.is_empty() {
            let port = tail.strip_prefix(':')?;
            if port.is_empty() || matches!(port.parse::<u16>(), Err(_) | Ok(0)) {
                return None;
            }
        }
        return Some(ipv6);
    }

    match raw.rsplit_once(':') {
        Some((host, port)) => {
            if host.is_empty()
                || host.contains(':')
                || port.is_empty()
                || matches!(port.parse::<u16>(), Err(_) | Ok(0))
            {
                return None;
            }
            Some(host)
        }
        None => Some(raw),
    }
}

/// Verifies `Authorization: Bearer <token>` in constant time when a bearer token is configured.
#[must_use]
pub fn verify_bearer_auth(headers: &HeaderMap, expected: Option<&SecretString>) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    let mut auth_values = headers.get_all(header::AUTHORIZATION).iter();
    let Some(first) = auth_values.next() else {
        return false;
    };
    if auth_values.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    let Some((scheme, token)) = raw.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer")
        || token.is_empty()
        || token
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    let actual_hash = Sha256::digest(token.as_bytes());
    let expected_hash = Sha256::digest(expected.expose().as_bytes());
    bool::from(actual_hash.as_slice().ct_eq(expected_hash.as_slice()))
}

/// Returns `true` if `Content-Type` is `application/json` (optionally with `charset=utf-8`).
#[must_use]
pub fn is_json_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(first) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    let mut parts = raw.split(';');
    let media_type = parts.next().map_or("", str::trim);
    if !media_type.eq_ignore_ascii_case("application/json") {
        return false;
    }
    for param in parts {
        let param = param.trim();
        if param.is_empty() {
            continue;
        }
        if let Some((key, val)) = param.split_once('=')
            && key.trim().eq_ignore_ascii_case("charset")
        {
            let clean = val.trim().trim_matches('"');
            if !clean.eq_ignore_ascii_case("utf-8") && !clean.eq_ignore_ascii_case("utf8") {
                return false;
            }
        }
    }
    true
}

/// Returns `true` if the `Accept` header is absent or permits `application/json`.
#[must_use]
pub fn accepts_json(headers: &HeaderMap) -> bool {
    let accept_headers: Vec<_> = headers.get_all(header::ACCEPT).iter().collect();
    if accept_headers.is_empty() {
        return true;
    }
    for val in accept_headers {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for item in raw.split(',') {
            let mut parts = item.split(';');
            let media = parts.next().map_or("", str::trim);
            if !(media.eq_ignore_ascii_case("application/json")
                || media.eq_ignore_ascii_case("application/*")
                || media == "*/*")
            {
                continue;
            }
            let mut q_positive = true;
            for param in parts {
                if let Some((key, qval)) = param.split_once('=')
                    && key.trim().eq_ignore_ascii_case("q")
                {
                    match qval.trim().parse::<f32>() {
                        Ok(parsed) if parsed.is_finite() && parsed > 0.0 => {}
                        _ => q_positive = false,
                    }
                }
            }
            if q_positive {
                return true;
            }
        }
    }
    false
}

/// Validates the optional `MCP-Protocol-Version` header against supported MCP versions.
#[must_use]
pub fn validate_protocol_version_header(headers: &HeaderMap, supported: &[&str]) -> bool {
    let mut values = headers.get_all("mcp-protocol-version").iter();
    let Some(first) = values.next() else {
        return true;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    supported.contains(&raw.trim())
}
