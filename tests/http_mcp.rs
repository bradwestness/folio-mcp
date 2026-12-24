//! Offline integration & security tests for the localhost Streamable HTTP MCP transport.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use folio_mcp::accounts::AccountManager;
use folio_mcp::config::{
    AppConfig, DiscoveryConfig, HttpConfig, ManualAccountConfig, SafetyConfig, WritesConfig,
};
use folio_mcp::error::FolioError;
use folio_mcp::mcp::MAX_MCP_LINE_BYTES;
use folio_mcp::mcp::http::{
    HttpServerConfig, load_token_file, normalize_allowed_hosts, parse_loopback_bind,
    resolve_bearer_token, serve_http_with_listener, validate_http_path,
};
use folio_mcp::sanitize::SecretString;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

fn test_manager() -> Arc<AccountManager> {
    Arc::new(AccountManager::new(AppConfig {
        safety: SafetyConfig::default(),
        writes: WritesConfig::default(),
        discovery: DiscoveryConfig {
            gnome_online_accounts: false,
            evolution_data_server: false,
            kde_accounts: false,
            macos_native: false,
            macos_mail_app: false,
            windows_outlook: false,
            allow_accounts: Vec::new(),
            deny_accounts: Vec::new(),
        },
        http: HttpConfig::default(),
        accounts: vec![ManualAccountConfig {
            id: "fastmail".into(),
            name: "Fastmail".into(),
            email: Some("alex@fastmail.com".into()),
            imap_host: Some("imap.fastmail.com".into()),
            imap_port: 993,
            imap_username: None,
            smtp_host: None,
            smtp_port: 465,
            smtp_username: None,
            caldav_url: Some("https://caldav.fastmail.com/dav/".into()),
            caldav_username: None,
            carddav_url: Some("https://carddav.fastmail.com/dav/".into()),
            carddav_username: None,
        }],
    }))
}

struct RunningHttpServer {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<folio_mcp::error::Result<()>>,
}

impl RunningHttpServer {
    async fn start(config: HttpServerConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback ephemeral port");
        let addr = listener.local_addr().expect("local_addr");
        let (shutdown, shutdown_rx) = watch::channel(false);
        let manager = test_manager();
        let handle = tokio::spawn(async move {
            serve_http_with_listener(manager, listener, config, shutdown_rx).await
        });
        Self {
            addr,
            shutdown,
            handle,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    async fn stop(self) {
        let _ = self.shutdown.send(true);
        let res = tokio::time::timeout(Duration::from_secs(5), self.handle)
            .await
            .expect("server shutdown within 5s")
            .expect("server task panicked");
        assert!(res.is_ok(), "server returned error on shutdown: {res:?}");
    }
}

async fn send_raw_http(addr: SocketAddr, raw_request: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    // Ignore write errors if the server rejects an oversized request early and closes the socket.
    let _ = stream.write_all(raw_request).await;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
        .await
        .expect("read timeout");
    String::from_utf8_lossy(&buf).into_owned()
}

#[test]
fn loopback_bind_and_path_and_allowed_hosts_validation() {
    assert_eq!(
        parse_loopback_bind("127.0.0.1:8787").unwrap().to_string(),
        "127.0.0.1:8787"
    );
    assert_eq!(
        parse_loopback_bind("LOCALHOST:9000").unwrap().to_string(),
        "127.0.0.1:9000"
    );
    assert_eq!(
        parse_loopback_bind("[::1]:8787").unwrap().to_string(),
        "[::1]:8787"
    );
    assert!(matches!(
        parse_loopback_bind("0.0.0.0:8787"),
        Err(FolioError::Config(_))
    ));
    assert!(matches!(
        parse_loopback_bind("[::]:8787"),
        Err(FolioError::Config(_))
    ));
    assert!(matches!(
        parse_loopback_bind("192.168.1.25:8787"),
        Err(FolioError::Config(_))
    ));
    assert!(matches!(
        parse_loopback_bind("100.64.0.10:8787"),
        Err(FolioError::Config(_))
    ));
    assert!(parse_loopback_bind("").is_err());

    assert_eq!(validate_http_path("/mcp").unwrap(), "/mcp");
    assert_eq!(validate_http_path("/v1/mcp").unwrap(), "/v1/mcp");
    assert!(validate_http_path("mcp").is_err());
    assert!(validate_http_path("/healthz").is_err());
    assert!(validate_http_path("/mcp?foo=bar").is_err());
    assert!(validate_http_path("/mcp#frag").is_err());
    assert!(validate_http_path("/mcp/../other").is_err());
    assert!(validate_http_path("/mcp//v1").is_err());

    let hosts =
        normalize_allowed_hosts(&["My-Host.Tailnet.ts.net".into(), "[fd7a::1]".into()]).unwrap();
    assert_eq!(hosts, vec!["my-host.tailnet.ts.net", "fd7a::1"]);
    assert!(normalize_allowed_hosts(&["https://example.com".into()]).is_err());
    assert!(normalize_allowed_hosts(&["example.com:8080".into()]).is_err());
    assert!(normalize_allowed_hosts(&["user@example.com".into()]).is_err());
}

#[test]
fn token_file_loading_precedence_and_toml_config() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cli_tok = dir.path().join("cli.tok");
    let cfg_tok = dir.path().join("cfg.tok");
    std::fs::write(&cli_tok, "cli-secret-token\r\n").expect("write cli token");
    std::fs::write(&cfg_tok, "cfg-secret-token\n").expect("write cfg token");

    let resolved = resolve_bearer_token(Some(&cli_tok), Some("env-token"), Some(&cfg_tok))
        .unwrap()
        .expect("token");
    assert_eq!(resolved.expose(), "cli-secret-token");

    let resolved_env = resolve_bearer_token(None, Some("env-token\n"), Some(&cfg_tok))
        .unwrap()
        .expect("token");
    assert_eq!(resolved_env.expose(), "env-token");

    let resolved_cfg = resolve_bearer_token(None, None, Some(&cfg_tok))
        .unwrap()
        .expect("token");
    assert_eq!(resolved_cfg.expose(), "cfg-secret-token");

    // Empty/whitespace env token must fail closed instead of silently disabling auth.
    assert!(resolve_bearer_token(None, Some(""), None).is_err());
    assert!(resolve_bearer_token(None, Some("   "), None).is_err());

    // Directory, oversized, or whitespace-containing token files must fail closed.
    assert!(load_token_file(dir.path()).is_err());
    let bad_tok = dir.path().join("bad.tok");
    std::fs::write(&bad_tok, "has space\n").expect("write bad");
    assert!(load_token_file(&bad_tok).is_err());

    let huge_tok = dir.path().join("huge.tok");
    std::fs::write(&huge_tok, "a".repeat(5000)).expect("write huge");
    assert!(load_token_file(&huge_tok).is_err());

    // TOML [http] section parses cleanly and rejects unknown keys.
    let parsed: AppConfig = toml::from_str(
        r#"
        [http]
        bind = "127.0.0.1:9191"
        path = "/folio"
        allowed_hosts = ["workstation.tailnet.ts.net"]
        "#,
    )
    .expect("valid [http] config");
    assert_eq!(parsed.http.bind, "127.0.0.1:9191");
    assert_eq!(parsed.http.path, "/folio");
    assert_eq!(
        parsed.http.allowed_hosts,
        vec!["workstation.tailnet.ts.net"]
    );

    assert!(
        toml::from_str::<AppConfig>("[http]\ntoken = \"plaintext-forbidden\"\n").is_err(),
        "inline plaintext tokens in [http] must be rejected by deny_unknown_fields"
    );
}

#[tokio::test]
async fn healthz_endpoint_and_security_headers() {
    let cfg = HttpServerConfig::build("127.0.0.1:0", "/mcp", None, &[]).expect("cfg");
    let srv = RunningHttpServer::start(cfg).await;
    let client = reqwest::Client::new();

    let health = client
        .get(srv.url("/healthz"))
        .send()
        .await
        .expect("healthz");
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(
        health
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        health
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let health_json: Value = health.json().await.expect("health json");
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["service"], "folio-mcp");

    let head = client.head(srv.url("/healthz")).send().await.expect("head");
    assert_eq!(head.status(), StatusCode::OK);
    let bad = client.post(srv.url("/healthz")).send().await.expect("post");
    assert_eq!(bad.status(), StatusCode::METHOD_NOT_ALLOWED);

    srv.stop().await;
}

#[tokio::test]
async fn streamable_http_mcp_lifecycle_batches_and_keepalive() {
    let cfg = HttpServerConfig::build("127.0.0.1:0", "/mcp", None, &[]).expect("cfg");
    let srv = RunningHttpServer::start(cfg).await;
    let client = reqwest::Client::new();

    // POST /mcp initialize (with standard Streamable HTTP Accept header)
    let init = client
        .post(srv.url("/mcp"))
        .header("Accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-03-26")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26" }
        }))
        .send()
        .await
        .expect("initialize");
    assert_eq!(init.status(), StatusCode::OK);
    let init_json: Value = init.json().await.expect("init json");
    assert_eq!(init_json["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init_json["result"]["serverInfo"]["name"], "folio-mcp");

    // Notification -> 202 Accepted with empty body
    let notif = client
        .post(srv.url("/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .send()
        .await
        .expect("notification");
    assert_eq!(notif.status(), StatusCode::ACCEPTED);
    assert!(notif.bytes().await.expect("bytes").is_empty());

    // tools/list -> 11 read-only tools
    let list = client
        .post(srv.url("/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }))
        .send()
        .await
        .expect("tools/list");
    assert_eq!(list.status(), StatusCode::OK);
    let list_json: Value = list.json().await.expect("tools/list json");
    let tools = list_json["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(tools.len(), 11);

    // tools/call list_accounts (reuses keep-alive connection)
    let call = client
        .post(srv.url("/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "list_accounts", "arguments": {} }
        }))
        .send()
        .await
        .expect("tools/call");
    assert_eq!(call.status(), StatusCode::OK);
    let call_json: Value = call.json().await.expect("call json");
    assert_eq!(call_json["result"]["isError"], false);
    let text = call_json["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(text.contains("fastmail"));

    // Batch with mixed request + notification -> 200 OK array
    let batch = client
        .post(srv.url("/mcp"))
        .json(&json!([
            { "jsonrpc": "2.0", "method": "notifications/initialized" },
            { "jsonrpc": "2.0", "id": 4, "method": "ping" }
        ]))
        .send()
        .await
        .expect("batch");
    assert_eq!(batch.status(), StatusCode::OK);
    let batch_json: Value = batch.json().await.expect("batch json");
    assert_eq!(batch_json.as_array().expect("array").len(), 1);
    assert_eq!(batch_json[0]["id"], 4);

    // Batch of only notifications -> 202 Accepted
    let notif_batch = client
        .post(srv.url("/mcp"))
        .json(&json!([
            { "jsonrpc": "2.0", "method": "notifications/initialized" }
        ]))
        .send()
        .await
        .expect("notif batch");
    assert_eq!(notif_batch.status(), StatusCode::ACCEPTED);

    srv.stop().await;
}

#[tokio::test]
async fn bearer_auth_dns_rebinding_and_header_guards() {
    let secret = "super-secret-folio-token-9f8e7d6c";
    let cfg = HttpServerConfig::build(
        "127.0.0.1:0",
        "/custom/mcp",
        Some(SecretString::new(secret)),
        &["workstation.tailnet.ts.net".into()],
    )
    .expect("cfg");
    assert!(
        !format!("{cfg:?}").contains(secret),
        "HttpServerConfig Debug must never leak bearer token"
    );

    let srv = RunningHttpServer::start(cfg).await;
    let client = reqwest::Client::new();

    // Wrong path -> 404
    let not_found = client
        .post(srv.url("/mcp"))
        .header("Authorization", format!("Bearer {secret}"))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .expect("404");
    assert_eq!(not_found.status(), StatusCode::NOT_FOUND);

    // Missing auth -> 401 with WWW-Authenticate and no secret leakage
    let unauth = client
        .post(srv.url("/custom/mcp"))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .expect("unauth");
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        unauth
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok()),
        Some("Bearer realm=\"folio-mcp\"")
    );
    let unauth_body = unauth.text().await.expect("body");
    assert!(!unauth_body.contains(secret));

    // Wrong bearer token -> 401
    let wrong = client
        .post(srv.url("/custom/mcp"))
        .header("Authorization", "Bearer wrong-token")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .expect("wrong token");
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    // Valid bearer token -> 200 OK
    let ok = client
        .post(srv.url("/custom/mcp"))
        .header("Authorization", format!("bearer {secret}"))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .expect("valid auth");
    assert_eq!(ok.status(), StatusCode::OK);

    // Duplicate Authorization header -> 401
    let dup_auth = send_raw_http(
        srv.addr,
        format!(
            "POST /custom/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {secret}\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        )
        .as_bytes(),
    )
    .await;
    assert!(dup_auth.starts_with("HTTP/1.1 401"), "got: {dup_auth}");

    srv.stop().await;
}

#[tokio::test]
async fn dns_rebinding_origin_and_host_guards() {
    let secret = "super-secret-folio-token-9f8e7d6c";
    let cfg = HttpServerConfig::build(
        "127.0.0.1:0",
        "/custom/mcp",
        Some(SecretString::new(secret)),
        &["workstation.tailnet.ts.net".into()],
    )
    .expect("cfg");
    let srv = RunningHttpServer::start(cfg).await;
    let client = reqwest::Client::new();

    // Origin header -> 403 Forbidden (even with valid bearer token and even on /healthz)
    let origin_mcp = client
        .post(srv.url("/custom/mcp"))
        .header("Origin", "https://evil.example")
        .header("Authorization", format!("Bearer {secret}"))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .expect("origin mcp");
    assert_eq!(origin_mcp.status(), StatusCode::FORBIDDEN);

    let origin_health = client
        .get(srv.url("/healthz"))
        .header("Origin", "http://localhost:3000")
        .send()
        .await
        .expect("origin health");
    assert_eq!(origin_health.status(), StatusCode::FORBIDDEN);

    // Raw TCP Host header DNS-rebinding checks: evil host rejected, allowed_hosts accepted.
    let bad_host = send_raw_http(
        srv.addr,
        b"GET /healthz HTTP/1.1\r\nHost: evil.example:8787\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(bad_host.starts_with("HTTP/1.1 403"), "got: {bad_host}");

    let allowed_host = send_raw_http(
        srv.addr,
        b"GET /healthz HTTP/1.1\r\nHost: workstation.tailnet.ts.net:8787\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        allowed_host.starts_with("HTTP/1.1 200"),
        "got: {allowed_host}"
    );

    let abs_uri = send_raw_http(
        srv.addr,
        b"GET http://evil.example/healthz HTTP/1.1\r\nHost: 127.0.0.1:8787\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(abs_uri.starts_with("HTTP/1.1 400"), "got: {abs_uri}");

    let zero_port_host = send_raw_http(
        srv.addr,
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        zero_port_host.starts_with("HTTP/1.1 403"),
        "got: {zero_port_host}"
    );

    srv.stop().await;
}

#[tokio::test]
async fn streamable_http_method_and_negotiation_guards() {
    let cfg = HttpServerConfig::build("127.0.0.1:0", "/mcp", None, &[]).expect("cfg");
    let srv = RunningHttpServer::start(cfg).await;
    let client = reqwest::Client::new();

    // GET /mcp and DELETE /mcp -> 405 Method Not Allowed with Allow: POST
    for resp in [
        client.get(srv.url("/mcp")).send().await.expect("get mcp"),
        client
            .delete(srv.url("/mcp"))
            .send()
            .await
            .expect("delete mcp"),
    ] {
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            resp.headers().get("allow").and_then(|v| v.to_str().ok()),
            Some("POST")
        );
    }

    // Wrong Content-Type -> 415
    let ct = client
        .post(srv.url("/mcp"))
        .header("Content-Type", "text/plain")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
        .send()
        .await
        .expect("wrong ct");
    assert_eq!(ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Wrong charset -> 415
    let bad_charset = client
        .post(srv.url("/mcp"))
        .header("Content-Type", "application/json; charset=iso-8859-1")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
        .send()
        .await
        .expect("bad charset");
    assert_eq!(bad_charset.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Disallowed Accept -> 406
    let accept_html = client
        .post(srv.url("/mcp"))
        .header("Accept", "text/html")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .expect("accept html");
    assert_eq!(accept_html.status(), StatusCode::NOT_ACCEPTABLE);

    let accept_q0 = client
        .post(srv.url("/mcp"))
        .header("Accept", "application/json; q=0, text/event-stream")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .expect("accept q0");
    assert_eq!(accept_q0.status(), StatusCode::NOT_ACCEPTABLE);

    let accept_nan = client
        .post(srv.url("/mcp"))
        .header("Accept", "application/json; q=NaN")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .expect("accept nan");
    assert_eq!(accept_nan.status(), StatusCode::NOT_ACCEPTABLE);

    // Unsupported MCP-Protocol-Version header -> 400
    let bad_ver = client
        .post(srv.url("/mcp"))
        .header("MCP-Protocol-Version", "1999-01-01")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .expect("bad ver");
    assert_eq!(bad_ver.status(), StatusCode::BAD_REQUEST);

    srv.stop().await;
}

#[tokio::test]
async fn streamable_http_jsonrpc_errors_and_size_caps() {
    let cfg = HttpServerConfig::build("127.0.0.1:0", "/mcp", None, &[]).expect("cfg");
    let srv = RunningHttpServer::start(cfg).await;
    let client = reqwest::Client::new();

    // Invalid JSON -> 400 with JSON-RPC -32700
    let invalid_json = client
        .post(srv.url("/mcp"))
        .header("Content-Type", "application/json")
        .body("{not-json")
        .send()
        .await
        .expect("invalid json");
    assert_eq!(invalid_json.status(), StatusCode::BAD_REQUEST);
    let invalid_body: Value = invalid_json.json().await.expect("err json");
    assert_eq!(invalid_body["error"]["code"], -32700);

    // Empty body -> 400 with -32700
    let empty = client
        .post(srv.url("/mcp"))
        .header("Content-Type", "application/json")
        .body("   ")
        .send()
        .await
        .expect("empty");
    assert_eq!(empty.status(), StatusCode::BAD_REQUEST);

    // Non-object JSON -> 400 with -32600
    let non_obj = client
        .post(srv.url("/mcp"))
        .header("Content-Type", "application/json")
        .body("42")
        .send()
        .await
        .expect("non obj");
    assert_eq!(non_obj.status(), StatusCode::BAD_REQUEST);
    let non_obj_json: Value = non_obj.json().await.expect("json");
    assert_eq!(non_obj_json["error"]["code"], -32600);

    // Unknown method (valid JSON-RPC) -> 200 OK with -32601
    let unknown_method = client
        .post(srv.url("/mcp"))
        .json(&json!({ "jsonrpc": "2.0", "id": 9, "method": "does/not_exist" }))
        .send()
        .await
        .expect("unknown method");
    assert_eq!(unknown_method.status(), StatusCode::OK);
    let unknown_json: Value = unknown_method.json().await.expect("json");
    assert_eq!(unknown_json["error"]["code"], -32601);

    // Declared Content-Length > 1 MiB -> immediate 413 Payload Too Large
    let oversized_len = MAX_MCP_LINE_BYTES + 128;
    let oversized_hdr = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {oversized_len}\r\nConnection: close\r\n\r\n"
    );
    let oversized_resp = send_raw_http(srv.addr, oversized_hdr.as_bytes()).await;
    assert!(
        oversized_resp.starts_with("HTTP/1.1 413"),
        "expected 413 for oversized Content-Length, got: {}",
        oversized_resp.lines().next().unwrap_or("")
    );

    // Invalid UTF-8 payload -> 400 with -32700
    let bad_utf8 = client
        .post(srv.url("/mcp"))
        .header("Content-Type", "application/json")
        .body(vec![0xffu8, 0xfe, 0xfd])
        .send()
        .await
        .expect("bad utf8");
    assert_eq!(bad_utf8.status(), StatusCode::BAD_REQUEST);
    let bad_utf8_json: Value = bad_utf8.json().await.expect("json");
    assert_eq!(bad_utf8_json["error"]["code"], -32700);

    // Chunked oversized body (> 1 MiB without Content-Length) -> 413 Payload Too Large.
    // Send exact MAX_MCP_LINE_BYTES (16 * 64 KiB) followed by a 1-byte overflow chunk so the
    // server drains the stream up to the limit and closes cleanly without unread bytes (Windows RST).
    let mut stream = TcpStream::connect(srv.addr).await.expect("connect chunked");
    stream
        .write_all(
            b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write chunked headers");
    let chunk_size = 64 * 1024;
    let mut chunk_frame = format!("{chunk_size:x}\r\n").into_bytes();
    chunk_frame.extend(std::iter::repeat_n(b'a', chunk_size));
    chunk_frame.extend_from_slice(b"\r\n");
    for _ in 0..16 {
        stream
            .write_all(&chunk_frame)
            .await
            .expect("write 64 KiB chunk");
    }
    let _ = stream.write_all(b"1\r\na\r\n").await;
    let mut chunked_buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut chunked_buf))
        .await
        .expect("chunked read timeout");
    let chunked_resp = String::from_utf8_lossy(&chunked_buf);
    assert!(
        chunked_resp.starts_with("HTTP/1.1 413"),
        "expected 413 for chunked oversized payload, got: {}",
        chunked_resp.lines().next().unwrap_or("")
    );

    srv.stop().await;
}
