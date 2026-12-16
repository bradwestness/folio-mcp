//! Configuration parsing and validation for the localhost Streamable HTTP MCP transport.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{FolioError, Result};
use crate::sanitize::SecretString;

/// Default loopback bind address for optional Streamable HTTP MCP mode.
pub const DEFAULT_HTTP_BIND: &str = "127.0.0.1:8787";
/// Default HTTP endpoint path for Streamable HTTP MCP requests.
pub const DEFAULT_HTTP_PATH: &str = "/mcp";
/// Health-check endpoint path (reserved; cannot be reused as the MCP endpoint).
pub const HEALTHZ_PATH: &str = "/healthz";
/// Environment variable checked for an optional shared HTTP bearer token.
pub const HTTP_TOKEN_ENV: &str = "FOLIO_MCP_HTTP_TOKEN";
/// Maximum accepted bearer token size in bytes (from file or environment).
const MAX_HTTP_TOKEN_BYTES: usize = 4096;
/// Maximum allowed endpoint path length in bytes.
const MAX_HTTP_PATH_BYTES: usize = 256;
/// Maximum number of configured extra allowed `Host` entries.
const MAX_ALLOWED_HOSTS: usize = 64;

/// Optional `[http]` section in `~/.config/folio-mcp/config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    /// Loopback bind address (`127.0.0.1:<port>`, `[::1]:<port>`, or `localhost:<port>`).
    #[serde(default = "default_http_bind")]
    pub bind: String,
    /// Endpoint path for Streamable HTTP MCP requests (defaults to `"/mcp"`).
    #[serde(default = "default_http_path")]
    pub path: String,
    /// Optional path to a file containing a shared bearer token.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// Optional additional allowed `Host` header hostnames (for reverse proxies such as
    /// `tailscale serve`). Loopback hosts (`localhost`, `127.0.0.1`, `::1`) are always allowed.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            bind: default_http_bind(),
            path: default_http_path(),
            token_file: None,
            allowed_hosts: Vec::new(),
        }
    }
}

fn default_http_bind() -> String {
    DEFAULT_HTTP_BIND.to_string()
}

fn default_http_path() -> String {
    DEFAULT_HTTP_PATH.to_string()
}

/// Validated runtime settings for the Streamable HTTP MCP server.
#[derive(Debug, Clone)]
pub struct HttpServerConfig {
    /// Loopback socket address to bind.
    pub bind: SocketAddr,
    /// Validated MCP endpoint path (e.g. `"/mcp"`).
    pub path: String,
    /// Optional shared bearer token required on MCP requests.
    pub bearer_token: Option<SecretString>,
    /// Normalized lowercase extra allowed `Host` header hostnames.
    pub allowed_hosts: Vec<String>,
}

impl HttpServerConfig {
    /// Validates and constructs an `HttpServerConfig` from raw bind, path, token, and host inputs.
    pub fn build(
        bind_raw: &str,
        path_raw: &str,
        bearer_token: Option<SecretString>,
        allowed_hosts_raw: &[String],
    ) -> Result<Self> {
        let bind = parse_loopback_bind(bind_raw)?;
        let path = validate_http_path(path_raw)?;
        let allowed_hosts = normalize_allowed_hosts(allowed_hosts_raw)?;
        if let Some(ref tok) = bearer_token {
            validate_bearer_token_value(tok.expose())?;
        }
        Ok(Self {
            bind,
            path,
            bearer_token,
            allowed_hosts,
        })
    }

    /// Builds an `HttpServerConfig` from `[http]` config values plus optional CLI/env overrides.
    pub fn from_config(
        cfg: &HttpConfig,
        bind_override: Option<&str>,
        path_override: Option<&str>,
        cli_token_file: Option<&Path>,
        env_token: Option<&str>,
        extra_allowed_hosts: &[String],
    ) -> Result<Self> {
        let bind_raw = bind_override.unwrap_or(cfg.bind.as_str());
        let path_raw = path_override.unwrap_or(cfg.path.as_str());
        let bearer_token =
            resolve_bearer_token(cli_token_file, env_token, cfg.token_file.as_deref())?;
        let mut combined_hosts = cfg.allowed_hosts.clone();
        combined_hosts.extend(extra_allowed_hosts.iter().cloned());
        Self::build(bind_raw, path_raw, bearer_token, &combined_hosts)
    }
}

/// Parses a bind address and strictly enforces that it resolves to a loopback IP.
pub fn parse_loopback_bind(raw: &str) -> Result<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(FolioError::Config(
            "HTTP bind address must not be empty".to_string(),
        ));
    }

    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && host.eq_ignore_ascii_case("localhost")
    {
        let port: u16 = port_str.parse().map_err(|_| {
            FolioError::Config(format!(
                "invalid port in HTTP bind address '{trimmed}'; expected localhost:<port>"
            ))
        })?;
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }

    let addr: SocketAddr = trimmed.parse().map_err(|_| {
        FolioError::Config(format!(
            "invalid HTTP bind address '{trimmed}'; expected a loopback IP:port such as 127.0.0.1:8787 or [::1]:8787"
        ))
    })?;

    if !addr.ip().is_loopback() {
        return Err(FolioError::Config(format!(
            "refusing to bind non-loopback address '{addr}': folio-mcp HTTP transport only allows loopback addresses (127.0.0.1, ::1, or localhost); expose over a tailnet via tailscale serve or a local proxy"
        )));
    }
    Ok(addr)
}

/// Validates the Streamable HTTP endpoint path (must begin with `/`, contain no query/fragment/traversal).
pub fn validate_http_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') || trimmed.len() > MAX_HTTP_PATH_BYTES {
        return Err(FolioError::Config(format!(
            "invalid HTTP path '{trimmed}': must start with '/' and be <= {MAX_HTTP_PATH_BYTES} bytes"
        )));
    }
    if trimmed == HEALTHZ_PATH {
        return Err(FolioError::Config(format!(
            "HTTP path '{HEALTHZ_PATH}' is reserved for health checks"
        )));
    }
    if trimmed.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, '?' | '#' | '\\') || !c.is_ascii()
    }) || trimmed.contains("//")
        || trimmed.split('/').any(|seg| seg == "." || seg == "..")
    {
        return Err(FolioError::Config(format!(
            "invalid HTTP path '{trimmed}': must be a clean ASCII path without query, fragment, whitespace, or dot segments"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates and normalizes additional allowed `Host` header hostnames.
pub fn normalize_allowed_hosts(raw_hosts: &[String]) -> Result<Vec<String>> {
    if raw_hosts.len() > MAX_ALLOWED_HOSTS {
        return Err(FolioError::Config(format!(
            "too many allowed_hosts entries (max {MAX_ALLOWED_HOSTS})"
        )));
    }
    let mut out = Vec::with_capacity(raw_hosts.len());
    for raw in raw_hosts {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 255 {
            return Err(FolioError::Config(
                "allowed_hosts entries must be non-empty and <= 255 bytes".to_string(),
            ));
        }
        let host = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        if host.is_empty()
            || host.chars().any(|c| {
                c.is_control()
                    || c.is_whitespace()
                    || matches!(c, '/' | '@' | '?' | '#' | '\\')
                    || !c.is_ascii()
            })
        {
            return Err(FolioError::Config(format!(
                "invalid allowed_hosts entry '{trimmed}': specify a bare hostname or IP without scheme, path, or whitespace"
            )));
        }
        if host.contains(':') && host.parse::<IpAddr>().is_err() {
            return Err(FolioError::Config(format!(
                "invalid allowed_hosts entry '{trimmed}': omit ':port' (ports are matched automatically)"
            )));
        }
        out.push(host.to_ascii_lowercase());
    }
    Ok(out)
}

/// Resolves the optional HTTP bearer token with precedence:
/// CLI `--http-token-file` > `FOLIO_MCP_HTTP_TOKEN` env var > config `[http] token_file`.
pub fn resolve_bearer_token(
    cli_token_file: Option<&Path>,
    env_token: Option<&str>,
    config_token_file: Option<&Path>,
) -> Result<Option<SecretString>> {
    if let Some(path) = cli_token_file {
        return load_token_file(path).map(Some);
    }
    if let Some(raw_env) = env_token {
        let trimmed = raw_env.trim_end_matches(&['\r', '\n'][..]);
        validate_bearer_token_value(trimmed)?;
        return Ok(Some(SecretString::new(trimmed)));
    }
    if let Some(path) = config_token_file {
        return load_token_file(path).map(Some);
    }
    Ok(None)
}

/// Reads and validates a bearer token from a regular file with bounded I/O.
pub fn load_token_file(path: &Path) -> Result<SecretString> {
    let meta = std::fs::metadata(path).map_err(|err| {
        FolioError::Config(format!(
            "failed to access HTTP token file {}: {err}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(FolioError::Config(format!(
            "HTTP token path is not a regular file: {}",
            path.display()
        )));
    }
    if meta.len() > MAX_HTTP_TOKEN_BYTES as u64 {
        return Err(FolioError::Config(format!(
            "HTTP token file {} exceeds maximum size of {MAX_HTTP_TOKEN_BYTES} bytes",
            path.display()
        )));
    }
    let file = std::fs::File::open(path).map_err(|err| {
        FolioError::Config(format!(
            "failed to open HTTP token file {}: {err}",
            path.display()
        ))
    })?;
    let open_meta = file.metadata().map_err(|err| {
        FolioError::Config(format!(
            "failed to inspect HTTP token file {}: {err}",
            path.display()
        ))
    })?;
    if !open_meta.is_file() {
        return Err(FolioError::Config(format!(
            "HTTP token path is not a regular file: {}",
            path.display()
        )));
    }

    let mut buf = Vec::new();
    file.take((MAX_HTTP_TOKEN_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|err| {
            FolioError::Config(format!(
                "failed to read HTTP token file {}: {err}",
                path.display()
            ))
        })?;
    if buf.len() > MAX_HTTP_TOKEN_BYTES {
        return Err(FolioError::Config(format!(
            "HTTP token file {} exceeds maximum size of {MAX_HTTP_TOKEN_BYTES} bytes",
            path.display()
        )));
    }
    let raw = String::from_utf8(buf).map_err(|_| {
        FolioError::Config(format!(
            "HTTP token file {} is not valid UTF-8",
            path.display()
        ))
    })?;
    let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
    validate_bearer_token_value(trimmed)?;
    Ok(SecretString::new(trimmed))
}

fn validate_bearer_token_value(token: &str) -> Result<()> {
    if token.is_empty() || token.len() > MAX_HTTP_TOKEN_BYTES {
        return Err(FolioError::Config(format!(
            "HTTP bearer token must be non-empty and <= {MAX_HTTP_TOKEN_BYTES} bytes"
        )));
    }
    if token
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || !c.is_ascii())
    {
        return Err(FolioError::Config(
            "HTTP bearer token must be printable ASCII without whitespace or control characters"
                .to_string(),
        ));
    }
    Ok(())
}
