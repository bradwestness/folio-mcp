//! Cross-platform end-to-end integration tests spawning the real compiled `folio-mcp`
//! binary on Linux, macOS, and Windows:
//! - `doctor` and `accounts` CLI subcommands with custom `--config`
//! - `serve` stdio JSON-RPC 2.0 lifecycle (including Windows CRLF `\r\n` framing)
//! - `serve --http` loopback Streamable HTTP subprocess with `--http-token-file`
//! - Live native OS keyring (`secret set` / `secret delete`) + loopback CalDAV/CardDAV
//!   E2E (`#[ignore]`, executed natively on macOS Keychain & Windows Credential Manager in CI)

use std::io::Write;
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use reqwest::StatusCode;
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const BIN: &str = env!("CARGO_BIN_EXE_folio-mcp");

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn write_manual_config(
    dir: &std::path::Path,
    caldav_url: &str,
    carddav_url: &str,
) -> std::path::PathBuf {
    let cfg_path = dir.join("config.toml");
    let toml = format!(
        r#"[discovery]
gnome_online_accounts = false
evolution_data_server = false
macos_native = false
macos_mail_app = false
windows_outlook = false

[[accounts]]
id = "e2e_manual"
name = "Cross-Platform E2E"
email = "tester@example.com"
caldav_url = "{caldav_url}"
carddav_url = "{carddav_url}"
"#
    );
    std::fs::write(&cfg_path, toml).expect("write config.toml");
    cfg_path
}

#[test]
fn cli_doctor_and_accounts_work_cross_platform() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = write_manual_config(
        dir.path(),
        "https://caldav.example.com/dav/",
        "https://carddav.example.com/dav/",
    );

    let doctor = Command::new(BIN)
        .args(["--config", cfg.to_str().expect("utf8 path"), "doctor"])
        .output()
        .expect("run doctor");
    assert!(
        doctor.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doctor.stderr)
    );
    let doctor_out = String::from_utf8(doctor.stdout).expect("utf8 doctor stdout");
    assert!(
        doctor_out.contains(&format!("folio-mcp doctor (os: {})", std::env::consts::OS)),
        "unexpected doctor banner: {doctor_out}"
    );
    assert!(doctor_out.contains("e2e_manual"));

    #[cfg(target_os = "linux")]
    assert!(doctor_out.contains("GNOME Online Accounts"));
    #[cfg(target_os = "macos")]
    assert!(doctor_out.contains("macOS Native"));
    #[cfg(target_os = "windows")]
    assert!(doctor_out.contains("Windows Credential Manager"));

    let accounts = Command::new(BIN)
        .args(["--config", cfg.to_str().expect("utf8 path"), "accounts"])
        .output()
        .expect("run accounts");
    assert!(
        accounts.status.success(),
        "accounts failed: {}",
        String::from_utf8_lossy(&accounts.stderr)
    );
    let parsed: Value = serde_json::from_slice(&accounts.stdout).expect("valid accounts JSON");
    let arr = parsed.as_array().expect("accounts array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], "e2e_manual");
    assert_eq!(arr[0]["source"], "manual_config");
    assert_eq!(arr[0]["capabilities"]["calendar"], true);
    assert_eq!(arr[0]["capabilities"]["contacts"], true);
    assert_eq!(arr[0]["capabilities"]["tasks"], true);
    assert_eq!(arr[0]["capabilities"]["mail"], false);

    // Missing explicit --config must fail closed with non-zero exit code.
    let missing = dir.path().join("does-not-exist.toml");
    let bad = Command::new(BIN)
        .args(["--config", missing.to_str().expect("utf8 path"), "accounts"])
        .output()
        .expect("run missing config");
    assert!(!bad.status.success());
}

#[test]
fn cli_serve_stdio_handles_mcp_lifecycle_and_crlf_cross_platform() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = write_manual_config(
        dir.path(),
        "https://caldav.example.com/dav/",
        "https://carddav.example.com/dav/",
    );

    let mut child = Command::new(BIN)
        .args(["--config", cfg.to_str().expect("utf8 path"), "serve"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn folio-mcp serve");

    let payload = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_accounts","arguments":{}}}),
    ]
    .iter()
    .map(ToString::to_string)
    .collect::<Vec<_>>()
    .join("\r\n")
        + "\r\n";

    {
        let mut stdin = child.stdin.take().expect("stdin");
        stdin.write_all(payload.as_bytes()).expect("write stdin");
    }

    let output = child.wait_with_output().expect("wait serve");
    assert!(
        output.status.success(),
        "serve failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let replies: Vec<Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("jsonrpc line"))
        .collect();
    assert_eq!(replies.len(), 4);
    assert_eq!(replies[0]["result"]["serverInfo"]["name"], "folio-mcp");
    assert_eq!(replies[1]["id"], 2);
    assert_eq!(replies[2]["result"]["tools"].as_array().unwrap().len(), 11);
    assert_eq!(
        replies[3]["result"]["structuredContent"]["accounts"][0]["id"],
        "e2e_manual"
    );
}

#[tokio::test]
async fn cli_serve_http_subprocess_serves_healthz_auth_and_mcp() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = write_manual_config(
        dir.path(),
        "https://caldav.example.com/dav/",
        "https://carddav.example.com/dav/",
    );
    let tok_path = dir.path().join("http-token.txt");
    let token = "cross-plat-e2e-bearer-token-9988";
    // Include Windows-style CRLF to verify cross-platform token trimming.
    std::fs::write(&tok_path, format!("{token}\r\n")).expect("write token file");

    let probe = TcpListener::bind("127.0.0.1:0").expect("bind free port");
    let port = probe.local_addr().expect("local_addr").port();
    drop(probe);
    let bind_addr = format!("127.0.0.1:{port}");

    let child = Command::new(BIN)
        .args([
            "--config",
            cfg.to_str().expect("utf8"),
            "serve",
            "--http",
            &bind_addr,
            "--http-token-file",
            tok_path.to_str().expect("utf8"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve --http");
    let _guard = ChildGuard::new(child);

    let client = reqwest::Client::new();
    let health_url = format!("http://{bind_addr}/healthz");
    let mcp_url = format!("http://{bind_addr}/mcp");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(resp) = client.get(&health_url).send().await
            && resp.status() == StatusCode::OK
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "folio-mcp serve --http did not become ready within 10s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Missing Bearer token -> 401
    let unauth = client
        .post(&mcp_url)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
        .send()
        .await
        .expect("unauth post");
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Valid Bearer token -> 200 OK
    let authed = client
        .post(&mcp_url)
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "list_accounts", "arguments": {} }
        }))
        .send()
        .await
        .expect("authed post");
    assert_eq!(authed.status(), StatusCode::OK);
    let body: Value = authed.json().await.expect("json");
    assert_eq!(body["result"]["isError"], false);
    assert_eq!(
        body["result"]["structuredContent"]["accounts"][0]["id"],
        "e2e_manual"
    );
}

struct KeyringCleanup {
    account_id: String,
    service: String,
}

impl Drop for KeyringCleanup {
    fn drop(&mut self) {
        let _ = Command::new(BIN)
            .args([
                "secret",
                "delete",
                &self.account_id,
                "--service",
                &self.service,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

async fn mount_dav_e2e_mocks(server: &MockServer, expected_auth: &str) {
    let cal_propfind = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
      <D:response>
        <D:href>/cal/primary/</D:href>
        <D:propstat><D:prop>
          <D:displayname>CI Calendar</D:displayname>
          <D:resourcetype><D:collection/><C:calendar/></D:resourcetype>
          <C:supported-calendar-component-set>
            <C:comp name="VEVENT"/>
            <C:comp name="VTODO"/>
          </C:supported-calendar-component-set>
        </D:prop></D:propstat>
      </D:response>
    </D:multistatus>"#;
    let cal_report = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
      <D:response>
        <D:href>/cal/primary/e1.ics</D:href>
        <D:propstat><D:prop>
          <C:calendar-data>BEGIN:VCALENDAR
BEGIN:VEVENT
UID:ci-ev-1
SUMMARY:Cross-Platform CI Check
DTSTART:20261208T150000Z
DTEND:20261208T160000Z
END:VEVENT
END:VCALENDAR</C:calendar-data>
        </D:prop></D:propstat>
      </D:response>
    </D:multistatus>"#;
    let card_propfind = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
      <D:response>
        <D:href>/contacts/default/</D:href>
        <D:propstat><D:prop>
          <D:displayname>CI Contacts</D:displayname>
          <D:resourcetype><D:collection/><CARD:addressbook/></D:resourcetype>
        </D:prop></D:propstat>
      </D:response>
    </D:multistatus>"#;
    let card_report = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
      <D:response>
        <D:href>/contacts/default/c1.vcf</D:href>
        <D:propstat><D:prop>
          <CARD:address-data>BEGIN:VCARD
VERSION:3.0
UID:ci-ct-1
FN:Ada Lovelace
EMAIL:ada@example.com
END:VCARD</CARD:address-data>
        </D:prop></D:propstat>
      </D:response>
    </D:multistatus>"#;

    for (verb, route, body) in [
        ("PROPFIND", "/cal/primary/", cal_propfind),
        ("REPORT", "/cal/primary/", cal_report),
        ("PROPFIND", "/contacts/default/", card_propfind),
        ("REPORT", "/contacts/default/", card_report),
    ] {
        Mock::given(method(verb))
            .and(path(route))
            .and(header("Authorization", expected_auth))
            .respond_with(ResponseTemplate::new(207).set_body_string(body))
            .mount(server)
            .await;
    }
}

fn run_serve_stdio_cli(cfg_path: &std::path::Path, payload: &str) -> std::process::Output {
    let mut serve = Command::new(BIN)
        .args(["--config", cfg_path.to_str().expect("utf8"), "serve"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    {
        let mut stdin = serve.stdin.take().expect("stdin");
        stdin.write_all(payload.as_bytes()).expect("write reqs");
    }
    serve.wait_with_output().expect("wait serve")
}

/// Full cross-platform E2E test exercising the REAL compiled `folio-mcp` binary with the
/// REAL native OS keyring (macOS Keychain / Windows Credential Manager / Linux Secret Service)
/// against live loopback `wiremock` CalDAV + CardDAV endpoints.
///
/// Ignored by default locally so developer keyrings are never modified; executed in CI on
/// `macos-latest` (ephemeral keychain) and `windows-latest` (Windows Credential Manager).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "touches native OS keyring; run via `cargo test --test cross_platform_e2e -- --ignored`"]
async fn cli_real_os_keyring_and_caldav_carddav_e2e() {
    let account_id = format!("folio_ci_e2e_{}", std::process::id());
    let secret = "ci-keyring-e2e-password-7741";
    let expected_auth = format!(
        "Basic {}",
        BASE64.encode(format!("tester@example.com:{secret}"))
    );

    // 1. Store password in the real OS keyring via `folio-mcp secret set` stdin (with CRLF).
    let mut set_child = Command::new(BIN)
        .args(["secret", "set", &account_id, "--service", "imap"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn secret set");
    set_child
        .stdin
        .take()
        .expect("stdin")
        .write_all(format!("{secret}\r\n").as_bytes())
        .expect("write secret");
    let set_out = set_child.wait_with_output().expect("wait secret set");
    assert!(
        set_out.status.success(),
        "secret set failed: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );
    let _cleanup = KeyringCleanup {
        account_id: account_id.clone(),
        service: "imap".to_string(),
    };

    // 2. Mount loopback CalDAV + CardDAV mocks requiring the exact keyring-backed Basic auth.
    let server = MockServer::start().await;
    mount_dav_e2e_mocks(&server, &expected_auth).await;

    // 3. Write config pointing at loopback mocks and invoke MCP tools via real `folio-mcp serve`.
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_path = dir.path().join("config.toml");
    let cfg_toml = format!(
        "[discovery]\ngnome_online_accounts = false\nevolution_data_server = false\nmacos_native = false\nmacos_mail_app = false\nwindows_outlook = false\n\n[[accounts]]\nid = \"{account_id}\"\nname = \"Keyring E2E\"\nemail = \"tester@example.com\"\ncaldav_url = \"{}/cal/primary/\"\ncarddav_url = \"{}/contacts/default/\"\n",
        server.uri(),
        server.uri()
    );
    std::fs::write(&cfg_path, cfg_toml).expect("write config");

    let payload = [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_calendars","arguments":{"account":account_id}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_events","arguments":{"account":account_id,"start":"2026-12-08","end":"2026-12-10"}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_contacts","arguments":{"account":account_id,"query":"ada"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_contact","arguments":{"account":account_id,"contact_id":"ada@example.com"}}}),
    ]
    .iter()
    .map(ToString::to_string)
    .collect::<Vec<_>>()
    .join("\n")
        + "\n";

    let cfg_owned = cfg_path.clone();
    let output = tokio::task::spawn_blocking(move || run_serve_stdio_cli(&cfg_owned, &payload))
        .await
        .expect("serve blocking task");
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(output.status.success(), "serve failed: {stderr}");
    assert!(!stdout.contains(secret), "secret leaked in stdout!");
    assert!(!stderr.contains(secret), "secret leaked in stderr!");

    let replies: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("json"))
        .collect();
    assert_eq!(replies.len(), 4);
    assert_eq!(
        replies[0]["result"]["structuredContent"]["calendars"][0]["name"],
        "CI Calendar"
    );
    assert_eq!(
        replies[1]["result"]["structuredContent"]["events"][0]["summary"],
        "Cross-Platform CI Check"
    );
    assert_eq!(
        replies[2]["result"]["structuredContent"]["contacts"][0]["full_name"],
        "Ada Lovelace"
    );
    assert_eq!(
        replies[3]["result"]["structuredContent"]["contact"]["id"],
        "ci-ct-1"
    );

    // 4. Delete keyring secret via CLI and verify deletion succeeds cleanly.
    let del = Command::new(BIN)
        .args(["secret", "delete", &account_id, "--service", "imap"])
        .output()
        .expect("run secret delete");
    assert!(
        del.status.success(),
        "secret delete failed: {}",
        String::from_utf8_lossy(&del.stderr)
    );
}
