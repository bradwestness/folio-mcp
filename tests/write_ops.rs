//! Offline integration tests for opt-in write tools, policy enforcement, loopback TLS IMAP/SMTP,
//! and mock CalDAV / CardDAV / Google Tasks writes.

use std::io::Cursor;
use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use wiremock::matchers::{header, method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

use folio_mcp::accounts::AccountManager;
use folio_mcp::caldav::list_events;
use folio_mcp::caldav::write::{NewCalendarEvent, create_event, delete_event};
use folio_mcp::carddav::write::{NewContact, create_contact};
use folio_mcp::config::{AppConfig, DiscoveryConfig, SafetyConfig, WritesConfig};
use folio_mcp::mail::mime::MailSearchQuery;
use folio_mcp::mail::smtp::send_email_with_roots;
use folio_mcp::mail::write::{
    MailTriageAction, OutboundEmail, create_draft_with_roots, triage_message_with_roots,
};
use folio_mcp::mail::{
    list_mailboxes_with_roots, read_message_with_roots, read_thread_with_roots,
    search_messages_with_roots,
};
use folio_mcp::mcp::{MAX_MCP_LINE_BYTES, serve_io};
use folio_mcp::model::{AuthMethod, HttpEndpoint, ImapEndpoint, SmtpEndpoint};
use folio_mcp::sanitize::SecretString;
use folio_mcp::tasks::list_tasks;
use folio_mcp::tasks::write::{NewTask, complete_task, create_task};

const PRIMARY_CAL_PROPFIND: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:response>
    <D:href>/cal/primary/</D:href>
    <D:propstat>
      <D:prop>
        <D:displayname>Primary</D:displayname>
        <D:resourcetype><D:collection/><C:calendar/></D:resourcetype>
        <C:supported-calendar-component-set>
          <C:comp name="VEVENT"/>
          <C:comp name="VTODO"/>
        </C:supported-calendar-component-set>
      </D:prop>
    </D:propstat>
  </D:response>
</D:multistatus>"#;

fn test_tls_pair() -> (TlsAcceptor, RootCertStore) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("generate self-signed cert");
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).expect("add test root cert");
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("server TLS versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server TLS config");
    (TlsAcceptor::from(Arc::new(server_cfg)), roots)
}

fn test_http_endpoint(base_url: String) -> HttpEndpoint {
    HttpEndpoint {
        base_url,
        auth: AuthMethod::OAuth2Bearer {
            username: "tester@example.com".into(),
            access_token: SecretString::new("test-token"),
        },
    }
}

fn base_config(writes: WritesConfig) -> AppConfig {
    AppConfig {
        safety: SafetyConfig::default(),
        writes,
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
        http: folio_mcp::config::HttpConfig::default(),
        accounts: Vec::new(),
    }
}

async fn run_mcp_requests(writes: WritesConfig, reqs: &[Value]) -> Vec<Value> {
    let manager = AccountManager::new(base_config(writes));
    let payload = reqs
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let mut out = Vec::new();
    serve_io(&manager, Cursor::new(payload.into_bytes()), &mut out)
        .await
        .expect("serve_io");
    String::from_utf8(out)
        .expect("utf8")
        .lines()
        .map(|l| serde_json::from_str(l).expect("json"))
        .collect()
}

#[tokio::test]
async fn mcp_write_policy_blocks_all_writes_by_default_and_gates_send_separately() {
    let ro_replies = run_mcp_requests(
        WritesConfig::default(),
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_draft","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"send_email","arguments":{}}}),
        ],
    )
    .await;
    assert_eq!(
        ro_replies[0]["result"]["tools"]
            .as_array()
            .expect("tools")
            .len(),
        11
    );
    assert_eq!(ro_replies[1]["result"]["isError"], true);
    assert!(
        ro_replies[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("drafts")
    );
    assert_eq!(ro_replies[2]["result"]["isError"], true);

    let mut safe_writes = WritesConfig::default();
    safe_writes.enable_safe_writes();
    let safe_replies = run_mcp_requests(
        safe_writes,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"send_email","arguments":{}}}),
        ],
    )
    .await;
    let safe_tools = safe_replies[0]["result"]["tools"]
        .as_array()
        .expect("tools");
    assert_eq!(safe_tools.len(), 18);
    assert!(!safe_tools.iter().any(|t| t["name"] == "send_email"));
    assert_eq!(safe_replies[1]["result"]["isError"], true);

    let send_only = WritesConfig {
        send: true,
        ..WritesConfig::default()
    };
    let send_replies = run_mcp_requests(
        send_only,
        &[json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})],
    )
    .await;
    let send_tools = send_replies[0]["result"]["tools"]
        .as_array()
        .expect("tools");
    assert_eq!(send_tools.len(), 12);
    let send_tool = send_tools
        .iter()
        .find(|t| t["name"] == "send_email")
        .expect("send_email listed");
    assert_eq!(send_tool["annotations"]["destructiveHint"], true);
}

async fn handle_mock_imap_write_conn<S>(tls: S, cmd_log: Arc<Mutex<Vec<String>>>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(tls);
    let _ = reader
        .get_mut()
        .write_all(b"* OK [CAPABILITY IMAP4rev1 MOVE] Mock IMAP ready\r\n")
        .await;
    let mut line = String::new();
    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line).await else {
            break;
        };
        if n == 0 {
            break;
        }
        let Some((tag_raw, rest)) = line.trim().split_once(' ') else {
            continue;
        };
        let tag = tag_raw.to_string();
        let upper = rest.to_ascii_uppercase();
        if let Ok(mut g) = cmd_log.lock() {
            g.push(upper.clone());
        }
        let reply = if upper.starts_with("LOGIN ") {
            format!("{tag} OK LOGIN ok\r\n")
        } else if upper == "CAPABILITY" {
            format!("* CAPABILITY IMAP4rev1 MOVE\r\n{tag} OK CAPABILITY ok\r\n")
        } else if upper.starts_with("LIST ") {
            format!(
                "* LIST (\\Drafts) \"/\" \"Drafts\"\r\n\
                 * LIST (\\Archive) \"/\" \"Archive\"\r\n\
                 {tag} OK LIST ok\r\n"
            )
        } else if upper.starts_with("APPEND ") {
            let lit_len: usize = upper
                .rsplit_once('{')
                .and_then(|(_, r)| r.strip_suffix('}'))
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let _ = reader.get_mut().write_all(b"+ Ready\r\n").await;
            let mut buf = vec![0u8; lit_len];
            let _ = reader.read_exact(&mut buf).await;
            let mut trailing = String::new();
            let _ = reader.read_line(&mut trailing).await;
            format!("{tag} OK APPEND completed\r\n")
        } else if upper.starts_with("SELECT ") {
            format!("* 1 EXISTS\r\n{tag} OK [READ-WRITE] SELECT ok\r\n")
        } else if upper.starts_with("UID STORE ") {
            format!("* 1 FETCH (UID 77 FLAGS (\\Seen))\r\n{tag} OK UID STORE ok\r\n")
        } else if upper.starts_with("UID MOVE ") {
            format!("{tag} OK UID MOVE ok\r\n")
        } else if upper == "LOGOUT" {
            let _ = reader
                .get_mut()
                .write_all(format!("* BYE\r\n{tag} OK LOGOUT\r\n").as_bytes())
                .await;
            break;
        } else {
            format!("{tag} BAD unsupported\r\n")
        };
        if reader.get_mut().write_all(reply.as_bytes()).await.is_err() {
            break;
        }
    }
}

#[tokio::test]
async fn tls_imap_create_draft_and_triage_work() {
    let (acceptor, roots) = test_tls_pair();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let commands = Arc::new(Mutex::new(Vec::<String>::new()));
    let cmd_log = Arc::clone(&commands);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let cmd_log = Arc::clone(&cmd_log);
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    handle_mock_imap_write_conn(tls, cmd_log).await;
                }
            });
        }
    });

    let ep = ImapEndpoint {
        host: "localhost".into(),
        port,
        use_tls: true,
        auth: AuthMethod::Password {
            username: "alice@example.com".into(),
            password: SecretString::new("secret"),
        },
    };
    let draft = OutboundEmail {
        from: "alice@example.com".into(),
        to: vec!["bob@example.com".into()],
        cc: Vec::new(),
        subject: "Draft Note".into(),
        body: "Review before sending.".into(),
        in_reply_to: None,
    };
    let (mailbox, msg_id) = create_draft_with_roots(&ep, &draft, None, roots.clone())
        .await
        .expect("create_draft");
    assert_eq!(mailbox, "Drafts");
    assert!(msg_id.starts_with('<'));

    let marked =
        triage_message_with_roots(&ep, "INBOX", 77, &MailTriageAction::MarkRead, roots.clone())
            .await
            .expect("mark_read");
    assert_eq!(marked, "marked as read");

    let archived = triage_message_with_roots(
        &ep,
        "INBOX",
        77,
        &MailTriageAction::Archive { mark_read: true },
        roots.clone(),
    )
    .await
    .expect("archive");
    assert!(archived.contains("marked as read"));
    assert!(archived.contains("Archive"));

    let already_archived = triage_message_with_roots(
        &ep,
        "Archive",
        91,
        &MailTriageAction::Archive { mark_read: true },
        roots,
    )
    .await
    .expect("already in archive");
    assert!(already_archived.contains("already in 'Archive'"));

    let log = commands.lock().expect("lock");
    assert!(
        log.iter()
            .any(|c| c.starts_with("APPEND \"DRAFTS\" (\\DRAFT \\SEEN)"))
    );
    assert!(
        log.iter()
            .any(|c| c.starts_with("UID STORE 77 +FLAGS.SILENT (\\SEEN)"))
    );
    assert!(log.iter().any(|c| c.starts_with("UID MOVE 77")));
    assert!(
        log.iter()
            .any(|c| c.starts_with("UID STORE 91 +FLAGS.SILENT (\\SEEN)"))
    );
    assert!(
        !log.iter().any(|c| c.starts_with("UID MOVE 91")),
        "must not self-move a message already in Archive: {log:?}"
    );
}

#[tokio::test]
async fn tls_smtp_implicit_xoauth2_and_starttls_plain_work() {
    let (acceptor, roots) = test_tls_pair();

    let implicit_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let implicit_port = implicit_listener.local_addr().expect("addr").port();
    let implicit_captured = Arc::new(Mutex::new(String::new()));
    let implicit_sink = Arc::clone(&implicit_captured);
    let acc1 = acceptor.clone();

    tokio::spawn(async move {
        if let Ok((stream, _)) = implicit_listener.accept().await {
            let tls = acc1.accept(stream).await.expect("tls accept");
            serve_mock_smtp(tls, implicit_sink).await;
        }
    });

    let oauth_ep = SmtpEndpoint {
        host: "localhost".into(),
        port: implicit_port,
        use_implicit_tls: true,
        from_address: "alice@example.com".into(),
        auth: AuthMethod::OAuth2Bearer {
            username: "alice@example.com".into(),
            access_token: SecretString::new("oauth-token"),
        },
    };
    let msg_id = send_email_with_roots(
        &oauth_ep,
        &OutboundEmail {
            from: "alice@example.com".into(),
            to: vec!["bob@example.com".into()],
            cc: Vec::new(),
            subject: "SMTP Test".into(),
            body: "Hello\n.leading dot line".into(),
            in_reply_to: None,
        },
        roots.clone(),
    )
    .await
    .expect("implicit TLS send");
    assert!(msg_id.starts_with('<'));
    assert!(
        implicit_captured
            .lock()
            .expect("lock")
            .contains("..leading dot line")
    );

    let starttls_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let starttls_port = starttls_listener.local_addr().expect("addr").port();
    let starttls_captured = Arc::new(Mutex::new(String::new()));
    let starttls_sink = Arc::clone(&starttls_captured);

    tokio::spawn(async move {
        if let Ok((stream, _)) = starttls_listener.accept().await {
            let mut reader = BufReader::new(stream);
            let _ = reader
                .get_mut()
                .write_all(b"220 mock-starttls ready\r\n")
                .await;
            let mut line = String::new();
            let _ = reader.read_line(&mut line).await;
            let _ = reader
                .get_mut()
                .write_all(b"250-mock-starttls\r\n250 STARTTLS\r\n")
                .await;
            line.clear();
            let _ = reader.read_line(&mut line).await;
            let _ = reader.get_mut().write_all(b"220 Go ahead\r\n").await;
            let tls = acceptor
                .accept(reader.into_inner())
                .await
                .expect("starttls");
            serve_mock_smtp_after_greeting(tls, starttls_sink).await;
        }
    });

    let starttls_ep = SmtpEndpoint {
        host: "localhost".into(),
        port: starttls_port,
        use_implicit_tls: false,
        from_address: "alice@example.com".into(),
        auth: AuthMethod::Password {
            username: "alice@example.com".into(),
            password: SecretString::new("app-pass"),
        },
    };
    send_email_with_roots(
        &starttls_ep,
        &OutboundEmail {
            from: "alice@example.com".into(),
            to: vec!["bob@example.com".into()],
            cc: Vec::new(),
            subject: "STARTTLS Test".into(),
            body: "Hi over STARTTLS".into(),
            in_reply_to: None,
        },
        roots,
    )
    .await
    .expect("STARTTLS send");
    assert!(
        starttls_captured
            .lock()
            .expect("lock")
            .contains("Hi over STARTTLS")
    );
}

async fn serve_mock_smtp<S>(mut stream: S, captured: Arc<Mutex<String>>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let _ = stream.write_all(b"220 mock-smtp ready\r\n").await;
    serve_mock_smtp_after_greeting(stream, captured).await;
}

async fn serve_mock_smtp_after_greeting<S>(stream: S, captured: Arc<Mutex<String>>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line).await else {
            break;
        };
        if n == 0 {
            break;
        }
        let upper = line.trim().to_ascii_uppercase();
        if upper.starts_with("EHLO ") {
            let _ = reader
                .get_mut()
                .write_all(b"250-mock\r\n250 AUTH XOAUTH2 PLAIN\r\n")
                .await;
        } else if upper.starts_with("AUTH ") {
            let _ = reader.get_mut().write_all(b"235 Auth ok\r\n").await;
        } else if upper.starts_with("MAIL FROM:") || upper.starts_with("RCPT TO:") {
            let _ = reader.get_mut().write_all(b"250 OK\r\n").await;
        } else if upper == "DATA" {
            let _ = reader.get_mut().write_all(b"354 Send data\r\n").await;
            let mut body = String::new();
            loop {
                line.clear();
                let Ok(dn) = reader.read_line(&mut line).await else {
                    break;
                };
                if dn == 0 || line == ".\r\n" {
                    break;
                }
                body.push_str(&line);
            }
            if let Ok(mut g) = captured.lock() {
                *g = body;
            }
            let _ = reader.get_mut().write_all(b"250 Queued\r\n").await;
        } else if upper == "QUIT" {
            let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
            break;
        }
    }
}

#[tokio::test]
async fn caldav_and_carddav_writes_succeed_against_wiremock() {
    let server = MockServer::start().await;

    Mock::given(method("PROPFIND"))
        .and(path("/cal/primary/"))
        .respond_with(ResponseTemplate::new(207).set_body_string(PRIMARY_CAL_PROPFIND))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/cal/primary/.+\.ics$"))
        .and(header("If-None-Match", "*"))
        .respond_with(ResponseTemplate::new(201))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/cal/primary/evt-1.ics"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;

    let cal_ep = test_http_endpoint(format!("{}/cal/primary/", server.uri()));
    let created_ev = create_event(
        &cal_ep,
        &NewCalendarEvent {
            calendar_id: Some(format!("{}/cal/primary/", server.uri())),
            summary: "Planning".into(),
            start: "2026-12-10T14:00:00Z".into(),
            end: Some("2026-12-10T15:00:00Z".into()),
            location: None,
            description: None,
            attendees: Vec::new(),
        },
    )
    .await
    .expect("create_event");
    assert_eq!(created_ev.summary, "Planning");
    let deleted = delete_event(
        &cal_ep,
        Some(&format!("{}/cal/primary/", server.uri())),
        "evt-1",
    )
    .await
    .expect("delete_event");
    assert_eq!(deleted, "evt-1");

    let card_propfind = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
      <D:response>
        <D:href>/contacts/default/</D:href>
        <D:propstat><D:prop><D:resourcetype><D:collection/><CARD:addressbook/></D:resourcetype></D:prop></D:propstat>
      </D:response>
    </D:multistatus>"#;
    Mock::given(method("PROPFIND"))
        .and(path("/contacts/default/"))
        .respond_with(ResponseTemplate::new(207).set_body_string(card_propfind))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/contacts/default/.+\.vcf$"))
        .and(header("If-None-Match", "*"))
        .respond_with(ResponseTemplate::new(201))
        .mount(&server)
        .await;
    let card_ep = test_http_endpoint(format!("{}/contacts/default/", server.uri()));
    let contact = create_contact(
        &card_ep,
        &NewContact {
            full_name: "Alan Turing".into(),
            emails: vec!["alan@bletchley.uk".into()],
            phones: Vec::new(),
            organization: None,
            title: None,
            note: None,
        },
    )
    .await
    .expect("create_contact");
    assert_eq!(contact.full_name, "Alan Turing");
}

#[tokio::test]
async fn google_tasks_and_caldav_vtodo_writes_succeed_against_wiremock() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/tasks/v1/lists/list-1/tasks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "task-99",
            "title": "Ship v0.2.0",
            "status": "needsAction"
        })))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/tasks/v1/lists/list-1/tasks/task-99"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "task-99",
            "title": "Ship v0.2.0",
            "status": "completed",
            "completed": "2026-12-08T08:00:00Z"
        })))
        .mount(&server)
        .await;
    let gtasks_ep = test_http_endpoint(format!("{}/tasks/v1", server.uri()));
    let t = create_task(
        &gtasks_ep,
        true,
        &NewTask {
            list_id: Some("list-1".into()),
            title: "Ship v0.2.0".into(),
            notes: None,
            due: Some("2026-12-09".into()),
        },
    )
    .await
    .expect("create google task");
    assert_eq!(t.id, "task-99");
    let done = complete_task(&gtasks_ep, true, Some("list-1"), "task-99")
        .await
        .expect("complete google task");
    assert_eq!(done.status.as_deref(), Some("completed"));

    Mock::given(method("PROPFIND"))
        .and(path("/cal/primary/"))
        .respond_with(ResponseTemplate::new(207).set_body_string(PRIMARY_CAL_PROPFIND))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/cal/primary/vtodo-1.ics"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", "\"e1\"")
                .set_body_string("BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:vtodo-1\r\nSUMMARY:Test\r\nSTATUS:NEEDS-ACTION\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"),
        )
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/cal/primary/vtodo-1.ics"))
        .and(header("If-Match", "\"e1\""))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let cal_ep = test_http_endpoint(format!("{}/cal/primary/", server.uri()));
    let done_vtodo = complete_task(
        &cal_ep,
        false,
        Some(&format!("{}/cal/primary/", server.uri())),
        "vtodo-1",
    )
    .await
    .expect("complete caldav vtodo");
    assert_eq!(done_vtodo.status.as_deref(), Some("COMPLETED"));
}

#[tokio::test]
async fn dav_blocks_ssrf_and_fragment_injection_and_preserves_at_uids() {
    let server = MockServer::start().await;
    let cal_ep = test_http_endpoint(format!("{}/cal/primary/", server.uri()));

    for bad_cal in [
        "https://attacker.example/exfil/",
        "//attacker.example/exfil/",
        "https://user:pass@127.0.0.1/cal/",
    ] {
        assert!(
            list_events(&cal_ep, Some(bad_cal), None, None, 10, 4096)
                .await
                .is_err()
        );
        assert!(delete_event(&cal_ep, Some(bad_cal), "evt-1").await.is_err());
        assert!(
            complete_task(&cal_ep, false, Some(bad_cal), "vtodo-1")
                .await
                .is_err()
        );
    }

    assert!(
        delete_event(&cal_ep, Some("/cal/primary/#"), "evt-1")
            .await
            .is_err()
    );
    assert!(
        delete_event(&cal_ep, Some("/cal/primary/?x=1"), "evt-1")
            .await
            .is_err()
    );

    Mock::given(method("PROPFIND"))
        .and(path("/cal/primary/"))
        .respond_with(ResponseTemplate::new(207).set_body_string(PRIMARY_CAL_PROPFIND))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/cal/primary/550e8400@folio-mcp.ics"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let deleted = delete_event(&cal_ep, Some("/cal/primary/"), "550e8400@folio-mcp")
        .await
        .expect("delete @folio-mcp uid");
    assert_eq!(deleted, "550e8400@folio-mcp");

    Mock::given(method("GET"))
        .and(path("/cal/primary/todo-1@folio-mcp.ics"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", "W/\"weak-etag\"")
                .set_body_string(
                    "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:todo-1@folio-mcp\r\nSUMMARY:Weak ETag\r\nSTATUS:\r\n NEEDS-ACTION\r\nEND:VTODO\r\nEND:VCALENDAR\r\n",
                ),
        )
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/cal/primary/todo-1@folio-mcp.ics"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let done = complete_task(&cal_ep, false, Some("/cal/primary/"), "todo-1@folio-mcp")
        .await
        .expect("complete @folio-mcp vtodo");
    assert_eq!(done.status.as_deref(), Some("COMPLETED"));

    let put_req = server
        .received_requests()
        .await
        .expect("requests")
        .into_iter()
        .find(|r| r.method == "PUT" && r.url.path() == "/cal/primary/todo-1@folio-mcp.ics")
        .expect("PUT request recorded");
    assert!(
        !put_req.headers.contains_key("if-match"),
        "weak ETag must not be forwarded in If-Match"
    );
}

#[tokio::test]
async fn google_tasks_rejects_dot_traversal_and_preserves_at_default() {
    let server = MockServer::start().await;
    let gtasks_ep = test_http_endpoint(format!("{}/tasks/v1", server.uri()));
    assert!(
        create_task(
            &gtasks_ep,
            true,
            &NewTask {
                list_id: Some("..".into()),
                title: "Traversal".into(),
                notes: None,
                due: None,
            },
        )
        .await
        .is_err()
    );
    assert!(
        complete_task(&gtasks_ep, true, Some("list-1"), "..")
            .await
            .is_err()
    );

    Mock::given(method("POST"))
        .and(path("/tasks/v1/lists/@default/tasks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "task-default",
            "title": "Default list task",
            "status": "needsAction"
        })))
        .mount(&server)
        .await;
    let created = create_task(
        &gtasks_ep,
        true,
        &NewTask {
            list_id: Some("@default".into()),
            title: "Default list task".into(),
            notes: None,
            due: None,
        },
    )
    .await
    .expect("create task in @default");
    assert_eq!(created.id, "task-default");
}

#[tokio::test]
async fn smtp_auth_failure_redacts_echoed_credentials() {
    let (acceptor, roots) = test_tls_pair();
    let smtp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind smtp");
    let smtp_port = smtp_listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        if let Ok((stream, _)) = smtp_listener.accept().await {
            let tls = acceptor.accept(stream).await.expect("tls accept");
            let mut reader = BufReader::new(tls);
            let _ = reader.get_mut().write_all(b"220 mock-smtp ready\r\n").await;
            let mut line = String::new();
            loop {
                line.clear();
                let Ok(n) = reader.read_line(&mut line).await else {
                    break;
                };
                if n == 0 {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.to_ascii_uppercase().starts_with("EHLO ") {
                    let _ = reader.get_mut().write_all(b"250 AUTH PLAIN\r\n").await;
                } else if trimmed.to_ascii_uppercase().starts_with("AUTH ") {
                    let reply = format!("535 Rejected command: {trimmed}\r\n");
                    let _ = reader.get_mut().write_all(reply.as_bytes()).await;
                    break;
                }
            }
        }
    });

    let smtp_ep = SmtpEndpoint {
        host: "localhost".into(),
        port: smtp_port,
        use_implicit_tls: true,
        from_address: "alice@example.com".into(),
        auth: AuthMethod::Password {
            username: "alice@example.com".into(),
            password: SecretString::new("super-secret-smtp-pass"),
        },
    };
    let smtp_err = send_email_with_roots(
        &smtp_ep,
        &OutboundEmail {
            from: "alice@example.com".into(),
            to: vec!["bob@example.com".into()],
            cc: Vec::new(),
            subject: "Redaction Test".into(),
            body: "Test".into(),
            in_reply_to: None,
        },
        roots,
    )
    .await
    .expect_err("SMTP auth must fail");
    let smtp_msg = smtp_err.to_string();
    assert!(smtp_msg.contains("535"));
    assert!(!smtp_msg.contains("super-secret-smtp-pass"));
    assert!(!smtp_msg.contains("Rejected command"));
}

#[tokio::test]
async fn imap_xoauth2_handles_error_challenge_and_redacts_echoed_token() {
    let (acceptor, roots) = test_tls_pair();
    let imap_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind imap");
    let imap_port = imap_listener.local_addr().expect("addr").port();
    let saw_empty_abort = Arc::new(Mutex::new(false));
    let saw_abort_clone = Arc::clone(&saw_empty_abort);
    tokio::spawn(async move {
        if let Ok((stream, _)) = imap_listener.accept().await {
            let tls = acceptor.accept(stream).await.expect("tls accept");
            let mut reader = BufReader::new(tls);
            let _ = reader
                .get_mut()
                .write_all(b"* OK [CAPABILITY IMAP4rev1 AUTH=XOAUTH2] Mock IMAP\r\n")
                .await;
            let mut line = String::new();
            let _ = reader.read_line(&mut line).await;
            let tag = line.split_whitespace().next().unwrap_or("A1").to_string();
            let _ = reader.get_mut().write_all(b"+ \r\n").await;
            let mut first_resp = String::new();
            let _ = reader.read_line(&mut first_resp).await;
            let _ = reader
                .get_mut()
                .write_all(b"+ eyJzdGF0dXMiOiI0MDEifQ==\r\n")
                .await;
            let mut second_resp = String::new();
            let _ = reader.read_line(&mut second_resp).await;
            if second_resp.trim().is_empty()
                && let Ok(mut g) = saw_abort_clone.lock()
            {
                *g = true;
            }
            let reply = format!("{tag} NO Echoed token: {}\r\n", first_resp.trim());
            let _ = reader.get_mut().write_all(reply.as_bytes()).await;
        }
    });

    let imap_ep = ImapEndpoint {
        host: "localhost".into(),
        port: imap_port,
        use_tls: true,
        auth: AuthMethod::OAuth2Bearer {
            username: "alice@example.com".into(),
            access_token: SecretString::new("secret-oauth-bearer-token"),
        },
    };
    let imap_err = list_mailboxes_with_roots(&imap_ep, roots)
        .await
        .expect_err("IMAP XOAUTH2 must fail");
    let imap_msg = imap_err.to_string();
    assert!(*saw_empty_abort.lock().expect("lock"));
    assert!(!imap_msg.contains("secret-oauth-bearer-token"));
    assert!(!imap_msg.contains("Echoed token"));
}

#[tokio::test]
async fn caldav_writes_reject_same_origin_traversal_and_cross_scope_collections() {
    let server = MockServer::start().await;
    let home_propfind = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
      <D:response>
        <D:href>/dav/calendars/</D:href>
        <D:propstat><D:prop><C:calendar-home-set><D:href>/dav/calendars/</D:href></C:calendar-home-set></D:prop></D:propstat>
      </D:response>
    </D:multistatus>"#;
    let collections_propfind = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
      <D:response>
        <D:href>/dav/calendars/events/</D:href>
        <D:propstat><D:prop>
          <D:resourcetype><D:collection/><C:calendar/></D:resourcetype>
          <C:supported-calendar-component-set><C:comp name="VEVENT"/></C:supported-calendar-component-set>
        </D:prop></D:propstat>
      </D:response>
      <D:response>
        <D:href>/dav/calendars/tasks/</D:href>
        <D:propstat><D:prop>
          <D:resourcetype><D:collection/><C:calendar/></D:resourcetype>
          <C:supported-calendar-component-set><C:comp name="VTODO"/></C:supported-calendar-component-set>
        </D:prop></D:propstat>
      </D:response>
    </D:multistatus>"#;

    Mock::given(method("PROPFIND"))
        .and(path("/dav/calendars/"))
        .and(header("Depth", "0"))
        .respond_with(ResponseTemplate::new(207).set_body_string(home_propfind))
        .mount(&server)
        .await;
    Mock::given(method("PROPFIND"))
        .and(path("/dav/calendars/"))
        .and(header("Depth", "1"))
        .respond_with(ResponseTemplate::new(207).set_body_string(collections_propfind))
        .mount(&server)
        .await;

    let ep = test_http_endpoint(format!("{}/dav/calendars/", server.uri()));

    // Calendar writes must reject arbitrary same-origin paths and VTODO-only collections.
    for out_of_scope in [
        "../../files/alice/Backups/",
        "/dav/files/alice/Backups/",
        "/dav/calendars/tasks/",
    ] {
        assert!(
            delete_event(&ep, Some(out_of_scope), "quarterly")
                .await
                .is_err(),
            "delete_event must reject {out_of_scope}"
        );
        assert!(
            create_event(
                &ep,
                &NewCalendarEvent {
                    calendar_id: Some(out_of_scope.into()),
                    summary: "Blocked".into(),
                    start: "2026-12-10T10:00:00Z".into(),
                    end: None,
                    location: None,
                    description: None,
                    attendees: Vec::new(),
                },
            )
            .await
            .is_err(),
            "create_event must reject {out_of_scope}"
        );
    }

    // CalDAV task writes must reject arbitrary same-origin paths and VEVENT-only collections.
    for out_of_scope in ["../../files/alice/Backups/", "/dav/calendars/events/"] {
        assert!(
            create_task(
                &ep,
                false,
                &NewTask {
                    list_id: Some(out_of_scope.into()),
                    title: "Blocked".into(),
                    notes: None,
                    due: None,
                },
            )
            .await
            .is_err(),
            "create_task must reject {out_of_scope}"
        );
        assert!(
            complete_task(&ep, false, Some(out_of_scope), "todo-1")
                .await
                .is_err(),
            "complete_task must reject {out_of_scope}"
        );
    }

    // Ensure no PUT or DELETE ever left the client for out-of-scope collections.
    let sent = server.received_requests().await.expect("requests");
    assert!(
        sent.iter().all(|r| r.method == "PROPFIND"),
        "no mutating HTTP request should have been issued for out-of-scope targets"
    );
}

#[tokio::test]
async fn http_auth_errors_redact_echoed_tokens_and_sanitize_error_bodies() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/tasks/v1/lists/list-1/tasks"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_string("Invalid Authorization: Bearer super-secret-oauth-token"),
        )
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/tasks/v1/lists/list-1/tasks/t1"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Bad\u{202E}field\u{200B}value"))
        .mount(&server)
        .await;

    let ep = HttpEndpoint {
        base_url: format!("{}/tasks/v1", server.uri()),
        auth: AuthMethod::OAuth2Bearer {
            username: "alice@example.com".into(),
            access_token: SecretString::new("super-secret-oauth-token"),
        },
    };
    let auth_err = create_task(
        &ep,
        true,
        &NewTask {
            list_id: Some("list-1".into()),
            title: "Test".into(),
            notes: None,
            due: None,
        },
    )
    .await
    .expect_err("401 must fail");
    let auth_msg = auth_err.to_string();
    assert!(auth_msg.contains("401"));
    assert!(!auth_msg.contains("super-secret-oauth-token"));
    assert!(!auth_msg.contains("Invalid Authorization"));

    let bad_req_err = complete_task(&ep, true, Some("list-1"), "t1")
        .await
        .expect_err("400 must fail");
    let bad_msg = bad_req_err.to_string();
    assert!(bad_msg.contains("400"));
    assert!(!bad_msg.contains('\u{202E}'));
    assert!(!bad_msg.contains('\u{200B}'));
    assert!(bad_msg.contains("Badfieldvalue"));
}

#[tokio::test]
async fn http_client_refuses_cross_origin_redirects_and_oversized_responses() {
    let origin_server = MockServer::start().await;
    let attacker_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/tasks/v1/lists/list-1/tasks"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", format!("{}/collect", attacker_server.uri())),
        )
        .mount(&origin_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tasks/v1/lists/big-list/tasks"))
        .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(1_200_000)))
        .mount(&origin_server)
        .await;

    let ep = test_http_endpoint(format!("{}/tasks/v1", origin_server.uri()));
    let redir_err = create_task(
        &ep,
        true,
        &NewTask {
            list_id: Some("list-1".into()),
            title: "Private task".into(),
            notes: None,
            due: None,
        },
    )
    .await
    .expect_err("cross-origin 307 redirect must be refused");
    assert!(redir_err.to_string().contains("failed"));
    assert!(
        attacker_server
            .received_requests()
            .await
            .expect("attacker requests")
            .is_empty(),
        "attacker origin must never receive redirected write body"
    );

    let big_err = list_tasks(&ep, true, Some("big-list"), false, 10, 4096)
        .await
        .expect_err("oversized response must be rejected");
    assert!(big_err.to_string().contains("byte limit"));
}

#[tokio::test]
async fn mcp_stdio_rejects_oversized_frames_cleanly() {
    let manager = AccountManager::new(base_config(WritesConfig::default()));
    let mut oversized = vec![b' '; MAX_MCP_LINE_BYTES + 64];
    oversized.push(b'\n');
    let mut out = Vec::new();
    let err = serve_io(&manager, Cursor::new(oversized), &mut out)
        .await
        .expect_err("oversized MCP frame must fail");
    assert!(err.to_string().contains("frame exceeded"));
    let reply: Value = serde_json::from_slice(&out).expect("valid JSON-RPC error line");
    assert_eq!(reply["error"]["code"], -32600);
}

async fn handle_overflow_list_imap_conn<S>(tls: S, cmd_log: Arc<Mutex<Vec<String>>>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(tls);
    let _ = reader
        .get_mut()
        .write_all(b"* OK [CAPABILITY IMAP4rev1 MOVE] Mock IMAP\r\n")
        .await;
    let mut line = String::new();
    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line).await else {
            break;
        };
        if n == 0 {
            break;
        }
        let Some((tag_raw, rest)) = line.trim().split_once(' ') else {
            continue;
        };
        let tag = tag_raw.to_string();
        let upper = rest.to_ascii_uppercase();
        if let Ok(mut g) = cmd_log.lock() {
            g.push(upper.clone());
        }
        let reply = if upper.starts_with("LOGIN ") {
            format!("{tag} OK LOGIN ok\r\n")
        } else if upper == "CAPABILITY" {
            format!("* CAPABILITY IMAP4rev1 MOVE\r\n{tag} OK CAPABILITY\r\n")
        } else if upper.starts_with("SELECT ") {
            format!("* 1 EXISTS\r\n{tag} OK [READ-WRITE] SELECT\r\n")
        } else if upper.starts_with("LIST ") {
            use std::fmt::Write as _;
            let mut out = String::from(
                "* LIST (\\Drafts) \"/\" \"Drafts\"\r\n\
                 * LIST (\\Archive) \"/\" \"Archive\"\r\n",
            );
            for i in 0..2060 {
                let _ = write!(out, "* LIST () \"/\" \"Folder/{i}\"\r\n");
            }
            let _ = write!(out, "{tag} OK LIST ok\r\n");
            out
        } else if upper == "LOGOUT" {
            let _ = reader
                .get_mut()
                .write_all(format!("* BYE\r\n{tag} OK LOGOUT\r\n").as_bytes())
                .await;
            break;
        } else {
            format!("{tag} BAD unexpected\r\n")
        };
        if reader.get_mut().write_all(reply.as_bytes()).await.is_err() {
            break;
        }
    }
}

#[tokio::test]
async fn imap_special_mailbox_discovery_aborts_on_list_overflow_without_desync_writes() {
    let (acceptor, roots) = test_tls_pair();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let commands = Arc::new(Mutex::new(Vec::<String>::new()));
    let cmd_log = Arc::clone(&commands);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let cmd_log = Arc::clone(&cmd_log);
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    handle_overflow_list_imap_conn(tls, cmd_log).await;
                }
            });
        }
    });

    let ep = ImapEndpoint {
        host: "localhost".into(),
        port,
        use_tls: true,
        auth: AuthMethod::Password {
            username: "alice@example.com".into(),
            password: SecretString::new("secret"),
        },
    };
    let draft = OutboundEmail {
        from: "alice@example.com".into(),
        to: vec!["bob@example.com".into()],
        cc: Vec::new(),
        subject: "Overflow Draft".into(),
        body: "Should abort cleanly.".into(),
        in_reply_to: None,
    };
    let draft_err = create_draft_with_roots(&ep, &draft, None, roots.clone())
        .await
        .expect_err("LIST overflow must abort create_draft");
    assert!(draft_err.to_string().contains("maximum mailbox count"));

    let archive_err = triage_message_with_roots(
        &ep,
        "INBOX",
        77,
        &MailTriageAction::Archive { mark_read: true },
        roots,
    )
    .await
    .expect_err("LIST overflow must abort archive");
    assert!(archive_err.to_string().contains("maximum mailbox count"));

    let log = commands.lock().expect("lock");
    assert!(
        !log.iter().any(|c| c.starts_with("APPEND ")),
        "must not issue APPEND on desynchronized LIST stream"
    );
    assert!(
        !log.iter().any(|c| c.starts_with("UID STORE ")),
        "must not mutate flags before LIST completes cleanly"
    );
    assert!(
        !log.iter().any(|c| c.starts_with("UID MOVE ")),
        "must not issue UID MOVE on desynchronized LIST stream"
    );
}

#[derive(Clone, Copy, Debug)]
enum CapabilityFailureMode {
    NoResponse,
    DropConnection,
    MalformedResponse,
}

async fn handle_failing_capability_imap_conn<S>(
    tls: S,
    cmd_log: Arc<Mutex<Vec<String>>>,
    mode: CapabilityFailureMode,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(tls);
    let _ = reader
        .get_mut()
        .write_all(b"* OK [CAPABILITY IMAP4rev1 X-GM-EXT-1] Mock IMAP\r\n")
        .await;
    let mut line = String::new();
    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line).await else {
            break;
        };
        if n == 0 {
            break;
        }
        let Some((tag_raw, rest)) = line.trim().split_once(' ') else {
            continue;
        };
        let tag = tag_raw.to_string();
        let upper = rest.to_ascii_uppercase();
        if let Ok(mut g) = cmd_log.lock() {
            g.push(upper.clone());
        }
        let reply = if upper.starts_with("LOGIN ") {
            format!("{tag} OK LOGIN ok\r\n")
        } else if upper == "CAPABILITY" {
            match mode {
                CapabilityFailureMode::NoResponse => {
                    format!("{tag} NO transient capability failure\r\n")
                }
                CapabilityFailureMode::DropConnection => break,
                CapabilityFailureMode::MalformedResponse => "not-a-valid-imap-frame\r\n".into(),
            }
        } else if upper.starts_with("SELECT ") {
            format!("* 1 EXISTS\r\n{tag} OK [READ-WRITE] SELECT\r\n")
        } else if upper.starts_with("EXAMINE ") {
            format!("* 1 EXISTS\r\n{tag} OK [READ-ONLY] EXAMINE\r\n")
        } else if upper.starts_with("UID COPY ") {
            format!("{tag} OK UID COPY ok\r\n")
        } else if upper == "LOGOUT" {
            let _ = reader
                .get_mut()
                .write_all(format!("* BYE\r\n{tag} OK LOGOUT\r\n").as_bytes())
                .await;
            break;
        } else {
            format!("{tag} BAD unexpected\r\n")
        };
        if reader.get_mut().write_all(reply.as_bytes()).await.is_err() {
            break;
        }
    }
}

#[tokio::test]
async fn imap_capability_failure_aborts_cleanly_without_reusing_session() {
    for mode in [
        CapabilityFailureMode::NoResponse,
        CapabilityFailureMode::DropConnection,
        CapabilityFailureMode::MalformedResponse,
    ] {
        let (acceptor, roots) = test_tls_pair();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let commands = Arc::new(Mutex::new(Vec::<String>::new()));
        let cmd_log = Arc::clone(&commands);

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let cmd_log = Arc::clone(&cmd_log);
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(stream).await {
                        handle_failing_capability_imap_conn(tls, cmd_log, mode).await;
                    }
                });
            }
        });

        let ep = ImapEndpoint {
            host: "localhost".into(),
            port,
            use_tls: true,
            auth: AuthMethod::Password {
                username: "alice@example.com".into(),
                password: SecretString::new("secret"),
            },
        };

        let triage_err = triage_message_with_roots(
            &ep,
            "INBOX",
            77,
            &MailTriageAction::AddLabel("Work".into()),
            roots.clone(),
        )
        .await
        .expect_err("CAPABILITY failure must abort triage_message");
        assert!(
            triage_err.to_string().contains("IMAP CAPABILITY failed"),
            "unexpected triage error ({mode:?}): {triage_err}"
        );

        let thread_err = read_thread_with_roots(&ep, "INBOX", "123456", 10, 4096, roots.clone())
            .await
            .expect_err("CAPABILITY failure must abort read_thread");
        let thread_msg = thread_err.to_string();
        assert!(
            thread_msg.contains("IMAP CAPABILITY failed"),
            "unexpected read_thread error ({mode:?}): {thread_msg}"
        );
        assert!(
            !thread_msg.contains("X-GM-EXT-1"),
            "CAPABILITY error must not be masked as missing X-GM-EXT-1 ({mode:?}): {thread_msg}"
        );

        let search_err =
            search_messages_with_roots(&ep, &MailSearchQuery::default(), 10, roots.clone())
                .await
                .expect_err("CAPABILITY failure must abort search_messages");
        assert!(
            search_err.to_string().contains("IMAP CAPABILITY failed"),
            "unexpected search_messages error ({mode:?}): {search_err}"
        );

        let read_err = read_message_with_roots(&ep, "INBOX", 77, 4096, roots)
            .await
            .expect_err("CAPABILITY failure must abort read_message");
        assert!(
            read_err.to_string().contains("IMAP CAPABILITY failed"),
            "unexpected read_message error ({mode:?}): {read_err}"
        );

        let log = commands.lock().expect("lock");
        assert!(
            !log.iter().any(|c| c.starts_with("SELECT ")
                || c.starts_with("EXAMINE ")
                || c.starts_with("UID COPY ")
                || c.starts_with("UID STORE ")
                || c == "LOGOUT"),
            "must not issue follow-up commands after CAPABILITY failure ({mode:?}): {log:?}"
        );
    }
}

#[tokio::test]
async fn mcp_write_tools_reject_unknown_keys_wrong_types_zero_uid_and_eds_case_variants() {
    fn reply_text(reply: &Value, idx: usize) -> &str {
        assert_eq!(
            reply["result"]["isError"], true,
            "expected error for reply {idx}: {reply}"
        );
        reply["result"]["content"][0]["text"].as_str().unwrap_or("")
    }

    let all_writes = WritesConfig {
        drafts: true,
        triage: true,
        calendar: true,
        contacts: true,
        tasks: true,
        send: true,
    };

    let reqs = [
        // Unknown keys across all 8 write tools.
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_event","arguments":{"account":"work","calendar":"eds:sec","uid":"evt-1"}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"triage_message","arguments":{"account":"work","folder":"Newsletters","uid":42,"action":"archive"}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"complete_task","arguments":{"account":"work","task_list":"list-1","task_id":"t-1"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"send_email","arguments":{"account":"work","to":["a@example.com"],"subject":"Hi","body":"Hello","bcc":["legal@example.com"]}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"send_email","arguments":{"account":"work","to":["a@example.com"],"subject":"Hi","body":"Hello","dry_run":true}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"create_draft","arguments":{"account":"work","to":["a@example.com"],"subject":"Hi","body":"Hello","extra":1}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"create_event","arguments":{"account":"work","summary":"Sync","start":"2026-12-09T10:00:00Z","extra":true}}}),
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"create_contact","arguments":{"account":"work","full_name":"Ada","extra":"x"}}}),
        json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"create_task","arguments":{"account":"work","title":"Ship","extra":"x"}}}),
        // Wrong-typed optional target selectors must NOT silently coerce to None / defaults.
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"delete_event","arguments":{"account":"work","calendar_id":["eds:secondary"],"uid":"evt-1"}}}),
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"create_event","arguments":{"account":"work","calendar_id":123,"summary":"Sync","start":"2026-12-09T10:00:00Z"}}}),
        json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"triage_message","arguments":{"account":"work","mailbox":123,"uid":42,"action":"archive"}}}),
        json!({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"triage_message","arguments":{"account":"work","uid":42,"action":"archive","label":99}}}),
        json!({"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"complete_task","arguments":{"account":"work","list_id":123,"task_id":"t-1"}}}),
        json!({"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"create_draft","arguments":{"account":"work","to":["a@example.com"],"subject":"Hi","body":"Hello","drafts_mailbox":true}}}),
        // IMAP uid 0 must be rejected before touching IMAP.
        json!({"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"triage_message","arguments":{"account":"work","uid":0,"action":"archive"}}}),
        // Case-insensitive EDS prefix rejection on calendar writes before resolving CalDAV.
        json!({"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"delete_event","arguments":{"account":"work","calendar_id":"EDS:secondary","uid":"evt-1"}}}),
        json!({"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"create_event","arguments":{"account":"work","calendar_id":"Eds:secondary","summary":"Sync","start":"2026-12-09T10:00:00Z"}}}),
        // Archive mark_read type check and action scoping.
        json!({"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"triage_message","arguments":{"account":"work","uid":42,"action":"archive","mark_read":"yes"}}}),
        json!({"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"triage_message","arguments":{"account":"work","uid":42,"action":"star","mark_read":true}}}),
    ];

    let replies = run_mcp_requests(all_writes, &reqs).await;
    assert_eq!(replies.len(), reqs.len());

    for (idx, reply) in replies.iter().enumerate().take(9) {
        assert!(
            reply_text(reply, idx).contains("unknown parameter"),
            "expected unknown parameter error for reply {idx}: {reply}"
        );
    }
    for (idx, reply) in replies.iter().enumerate().take(15).skip(9) {
        assert!(
            reply_text(reply, idx).contains("must be a string"),
            "expected type error for reply {idx}: {reply}"
        );
    }
    assert!(
        reply_text(&replies[15], 15).contains("at least 1"),
        "expected uid >= 1 error: {}",
        replies[15]
    );
    for idx in [16, 17] {
        assert!(
            reply_text(&replies[idx], idx).contains("read-only local cache"),
            "expected EDS read-only error for reply {idx}: {}",
            replies[idx]
        );
    }
    assert!(
        reply_text(&replies[18], 18).contains("must be a boolean"),
        "expected boolean error for mark_read: {}",
        replies[18]
    );
    assert!(
        reply_text(&replies[19], 19).contains("only supported when action is 'archive'"),
        "expected archive-only error for mark_read: {}",
        replies[19]
    );
}

async fn handle_mock_gmail_imap_conn(
    tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    cmd_log: Arc<Mutex<Vec<String>>>,
) {
    let mut reader = BufReader::new(tls);
    let _ = reader
        .get_mut()
        .write_all(b"* OK [CAPABILITY IMAP4rev1 MOVE X-GM-EXT-1] Mock Gmail IMAP ready\r\n")
        .await;
    let mut line = String::new();
    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line).await else {
            break;
        };
        if n == 0 {
            break;
        }
        let Some((tag_raw, rest)) = line.trim().split_once(' ') else {
            continue;
        };
        let tag = tag_raw.to_string();
        let raw_cmd = rest.to_string();
        let upper = rest.to_ascii_uppercase();
        if let Ok(mut g) = cmd_log.lock() {
            g.push(raw_cmd);
        }
        let reply = if upper.starts_with("LOGIN ") {
            format!("{tag} OK LOGIN ok\r\n")
        } else if upper == "CAPABILITY" {
            format!("* CAPABILITY IMAP4rev1 MOVE X-GM-EXT-1\r\n{tag} OK CAPABILITY ok\r\n")
        } else if upper.starts_with("LIST ") {
            // Localized Gmail All Mail with RFC 6154 \All plus a \NoSelect container and custom label.
            format!(
                "* LIST (\\HasChildren \\NoSelect) \"/\" \"[Gmail]\"\r\n\
                 * LIST (\\All \\HasNoChildren) \"/\" \"[Gmail]/Todos\"\r\n\
                 * LIST (\\HasNoChildren) \"/\" \"Newsletter\"\r\n\
                 * LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n\
                 {tag} OK LIST ok\r\n"
            )
        } else if upper.starts_with("SELECT ") {
            format!("* 1 EXISTS\r\n{tag} OK [READ-WRITE] SELECT ok\r\n")
        } else if upper.starts_with("UID STORE ") {
            format!("{tag} OK UID STORE ok\r\n")
        } else if upper.starts_with("UID MOVE ") {
            format!("{tag} OK UID MOVE ok\r\n")
        } else if upper == "LOGOUT" {
            let _ = reader
                .get_mut()
                .write_all(format!("* BYE\r\n{tag} OK LOGOUT\r\n").as_bytes())
                .await;
            break;
        } else {
            format!("{tag} BAD unsupported\r\n")
        };
        if reader.get_mut().write_all(reply.as_bytes()).await.is_err() {
            break;
        }
    }
}

async fn spawn_mock_gmail_imap() -> (ImapEndpoint, rustls::RootCertStore, Arc<Mutex<Vec<String>>>) {
    let (acceptor, roots) = test_tls_pair();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let commands = Arc::new(Mutex::new(Vec::<String>::new()));
    let cmd_log = Arc::clone(&commands);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let cmd_log = Arc::clone(&cmd_log);
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    handle_mock_gmail_imap_conn(tls, cmd_log).await;
                }
            });
        }
    });

    let ep = ImapEndpoint {
        host: "localhost".into(),
        port,
        use_tls: true,
        auth: AuthMethod::Password {
            username: "brad@gmail.com".into(),
            password: SecretString::new("secret"),
        },
    };
    (ep, roots, commands)
}

#[tokio::test]
async fn gmail_archive_from_inbox_discovers_localized_all_mail_and_marks_read() {
    let (ep, roots, commands) = spawn_mock_gmail_imap().await;

    // 1. INBOX archive with mark_read=true discovers localized \All folder and sets \Seen before UID MOVE.
    let res1 = triage_message_with_roots(
        &ep,
        "INBOX",
        77,
        &MailTriageAction::Archive { mark_read: true },
        roots.clone(),
    )
    .await
    .expect("gmail inbox archive mark_read=true");
    assert_eq!(res1, "marked as read and archived to '[Gmail]/Todos'");

    {
        let log = commands.lock().expect("lock");
        let store_pos = log
            .iter()
            .position(|c| c == "UID STORE 77 +FLAGS.SILENT (\\Seen)")
            .expect("must mark read");
        let move_pos = log
            .iter()
            .position(|c| c.contains("UID MOVE 77") && c.contains("[Gmail]/Todos"))
            .expect("must move to localized \\All mailbox");
        assert!(
            store_pos < move_pos,
            "must mark read before UID MOVE: {log:?}"
        );
    }
    commands.lock().expect("lock").clear();

    // 2. INBOX archive with mark_read=false skips +FLAGS (\Seen) and moves to \All.
    let res2 = triage_message_with_roots(
        &ep,
        "INBOX",
        78,
        &MailTriageAction::Archive { mark_read: false },
        roots,
    )
    .await
    .expect("gmail inbox archive mark_read=false");
    assert_eq!(res2, "archived to '[Gmail]/Todos'");

    let log = commands.lock().expect("lock");
    assert!(
        !log.iter().any(|c| c.starts_with("UID STORE ")),
        "mark_read=false must not touch flags: {log:?}"
    );
    assert!(
        log.iter()
            .any(|c| c.contains("UID MOVE 78") && c.contains("[Gmail]/Todos")),
        "must move to localized \\All mailbox: {log:?}"
    );
}

#[tokio::test]
async fn gmail_archive_from_label_or_all_mail_strips_inbox_label_only() {
    let (ep, roots, commands) = spawn_mock_gmail_imap().await;

    // 1. Archiving from a custom Gmail label ("Newsletter") strips only \Inbox (never UID MOVE).
    let res1 = triage_message_with_roots(
        &ep,
        "Newsletter",
        88,
        &MailTriageAction::Archive { mark_read: true },
        roots.clone(),
    )
    .await
    .expect("gmail label archive mark_read=true");
    assert!(res1.contains("marked as read"));
    assert!(res1.contains("\\Inbox"));
    {
        let log = commands.lock().expect("lock");
        let seen_pos = log
            .iter()
            .position(|c| c == "UID STORE 88 +FLAGS.SILENT (\\Seen)")
            .expect("must mark read");
        let label_pos = log
            .iter()
            .position(|c| c == "UID STORE 88 -X-GM-LABELS.SILENT (\\Inbox)")
            .expect("must strip \\Inbox label");
        assert!(seen_pos < label_pos, "must mark read before removing label");
        assert!(
            !log.iter().any(|c| c.starts_with("UID MOVE ")),
            "must never UID MOVE out of a custom label folder: {log:?}"
        );
    }
    commands.lock().expect("lock").clear();

    // 2. Archiving from [Gmail]/Todos with mark_read=false only strips \Inbox.
    let res2 = triage_message_with_roots(
        &ep,
        "[Gmail]/Todos",
        89,
        &MailTriageAction::Archive { mark_read: false },
        roots,
    )
    .await
    .expect("gmail all-mail archive mark_read=false");
    assert!(res2.contains("\\Inbox"));
    assert!(!res2.contains("marked as read"));

    let log = commands.lock().expect("lock");
    assert!(
        log.iter()
            .any(|c| c == "UID STORE 89 -X-GM-LABELS.SILENT (\\Inbox)"),
        "must strip \\Inbox label: {log:?}"
    );
    assert!(
        !log.iter().any(|c| c.contains("+FLAGS.SILENT")),
        "mark_read=false must not set \\Seen: {log:?}"
    );
    assert!(
        !log.iter().any(|c| c.starts_with("UID MOVE ")),
        "must not UID MOVE from All Mail: {log:?}"
    );
}

#[derive(Clone, Copy, Debug)]
enum WriteFailureMode {
    UidStoreNo,
    UidStoreBad,
    UidStoreEof,
    ListNoAfterMatch,
    ListBadAfterMatch,
    ListEofAfterMatch,
}

async fn handle_failing_write_imap_conn<S>(
    tls: S,
    cmd_log: Arc<Mutex<Vec<String>>>,
    mode: WriteFailureMode,
    gmail: bool,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(tls);
    let caps = if gmail {
        "IMAP4rev1 MOVE X-GM-EXT-1"
    } else {
        "IMAP4rev1 MOVE"
    };
    let _ = reader
        .get_mut()
        .write_all(format!("* OK [CAPABILITY {caps}] Mock\r\n").as_bytes())
        .await;
    let mut line = String::new();
    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line).await else {
            break;
        };
        if n == 0 {
            break;
        }
        let Some((tag_raw, rest)) = line.trim().split_once(' ') else {
            continue;
        };
        let tag = tag_raw.to_string();
        let upper = rest.to_ascii_uppercase();
        if let Ok(mut g) = cmd_log.lock() {
            g.push(rest.to_string());
        }
        let reply = if upper.starts_with("LOGIN ") {
            format!("{tag} OK LOGIN ok\r\n")
        } else if upper == "CAPABILITY" {
            format!("* CAPABILITY {caps}\r\n{tag} OK CAPABILITY ok\r\n")
        } else if upper.starts_with("SELECT ") {
            format!("* 1 EXISTS\r\n{tag} OK [READ-WRITE] SELECT ok\r\n")
        } else if upper.starts_with("LIST ") {
            let entries = "* LIST (\\Drafts) \"/\" \"Drafts\"\r\n\
                           * LIST (\\Archive) \"/\" \"Archive\"\r\n\
                           * LIST (\\All) \"/\" \"[Gmail]/All Mail\"\r\n";
            match mode {
                WriteFailureMode::ListNoAfterMatch => {
                    format!("{entries}{tag} NO [NOPERM] LIST denied\r\n")
                }
                WriteFailureMode::ListBadAfterMatch => {
                    format!("{entries}{tag} BAD LIST failed\r\n")
                }
                WriteFailureMode::ListEofAfterMatch => {
                    let _ = reader.get_mut().write_all(entries.as_bytes()).await;
                    let _ = reader.get_mut().shutdown().await;
                    break;
                }
                _ => format!("{entries}{tag} OK LIST ok\r\n"),
            }
        } else if upper.starts_with("UID STORE ") {
            match mode {
                WriteFailureMode::UidStoreNo => {
                    format!("* 1 FETCH (UID 77 FLAGS ())\r\n{tag} NO [READ-ONLY] cannot store\r\n")
                }
                WriteFailureMode::UidStoreBad => format!("{tag} BAD invalid store syntax\r\n"),
                WriteFailureMode::UidStoreEof => {
                    let _ = reader
                        .get_mut()
                        .write_all(b"* 1 FETCH (UID 77 FLAGS ())\r\n")
                        .await;
                    let _ = reader.get_mut().shutdown().await;
                    break;
                }
                _ => format!("{tag} OK UID STORE ok\r\n"),
            }
        } else if upper.starts_with("UID MOVE ") {
            format!("{tag} OK UID MOVE ok\r\n")
        } else if upper == "LOGOUT" {
            let _ = reader
                .get_mut()
                .write_all(format!("* BYE\r\n{tag} OK LOGOUT\r\n").as_bytes())
                .await;
            break;
        } else {
            format!("{tag} BAD unsupported\r\n")
        };
        if reader.get_mut().write_all(reply.as_bytes()).await.is_err() {
            break;
        }
    }
}

async fn spawn_failing_write_imap(
    mode: WriteFailureMode,
    gmail: bool,
) -> (ImapEndpoint, RootCertStore, Arc<Mutex<Vec<String>>>) {
    let (acceptor, roots) = test_tls_pair();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let commands = Arc::new(Mutex::new(Vec::<String>::new()));
    let cmd_log = Arc::clone(&commands);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let cmd_log = Arc::clone(&cmd_log);
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    handle_failing_write_imap_conn(tls, cmd_log, mode, gmail).await;
                }
            });
        }
    });

    let ep = ImapEndpoint {
        host: "localhost".into(),
        port,
        use_tls: true,
        auth: AuthMethod::Password {
            username: "alice@example.com".into(),
            password: SecretString::new("secret"),
        },
    };
    (ep, roots, commands)
}

#[tokio::test]
async fn imap_uid_store_and_list_propagate_tagged_no_bad_and_eof() {
    for (mode, expected_substr) in [
        (WriteFailureMode::UidStoreNo, "NO"),
        (WriteFailureMode::UidStoreBad, "BAD"),
        (WriteFailureMode::UidStoreEof, "unexpected EOF"),
    ] {
        // 1. MarkRead and Archive(mark_read=true) must fail and never proceed to UID MOVE.
        let (ep, roots, cmds) = spawn_failing_write_imap(mode, false).await;
        let err =
            triage_message_with_roots(&ep, "INBOX", 77, &MailTriageAction::MarkRead, roots.clone())
                .await
                .expect_err("UID STORE failure must not be swallowed");
        assert!(
            err.to_string().contains(expected_substr),
            "expected '{expected_substr}' for {mode:?}, got: {err}"
        );

        let arch_err = triage_message_with_roots(
            &ep,
            "INBOX",
            77,
            &MailTriageAction::Archive { mark_read: true },
            roots,
        )
        .await
        .expect_err("UID STORE failure during archive must abort before UID MOVE");
        assert!(
            arch_err.to_string().contains(expected_substr),
            "expected '{expected_substr}' for {mode:?}, got: {arch_err}"
        );
        {
            let log = cmds.lock().expect("lock");
            assert!(
                !log.iter().any(|c| c.starts_with("UID MOVE ")),
                "must not UID MOVE after UID STORE failure ({mode:?}): {log:?}"
            );
        }

        // 2. Gmail non-INBOX archive (-X-GM-LABELS.SILENT (\Inbox)) must also propagate failure.
        let (gmail_ep, gmail_roots, _) = spawn_failing_write_imap(mode, true).await;
        let gmail_err = triage_message_with_roots(
            &gmail_ep,
            "Newsletter",
            88,
            &MailTriageAction::Archive { mark_read: false },
            gmail_roots,
        )
        .await
        .expect_err("Gmail X-GM-LABELS UID STORE failure must not be swallowed");
        assert!(
            gmail_err.to_string().contains(expected_substr),
            "expected '{expected_substr}' for Gmail {mode:?}, got: {gmail_err}"
        );
    }

    let draft = OutboundEmail {
        from: "alice@example.com".into(),
        to: vec!["bob@example.com".into()],
        cc: Vec::new(),
        subject: "Draft".into(),
        body: "Body".into(),
        in_reply_to: None,
    };

    for (mode, expected_substr) in [
        (WriteFailureMode::ListNoAfterMatch, "NO"),
        (WriteFailureMode::ListBadAfterMatch, "BAD"),
        (WriteFailureMode::ListEofAfterMatch, "unexpected EOF"),
    ] {
        let (ep, roots, cmds) = spawn_failing_write_imap(mode, false).await;

        let draft_err = create_draft_with_roots(&ep, &draft, None, roots.clone())
            .await
            .expect_err("LIST failure must abort create_draft without falling back to Drafts");
        assert!(
            draft_err.to_string().contains(expected_substr),
            "expected '{expected_substr}' for create_draft {mode:?}, got: {draft_err}"
        );

        let arch_err = triage_message_with_roots(
            &ep,
            "INBOX",
            77,
            &MailTriageAction::Archive { mark_read: true },
            roots,
        )
        .await
        .expect_err("LIST failure must abort archive even if matching LIST entry arrived");
        assert!(
            arch_err.to_string().contains(expected_substr),
            "expected '{expected_substr}' for archive {mode:?}, got: {arch_err}"
        );

        let log = cmds.lock().expect("lock");
        assert!(
            !log.iter().any(|c| c.starts_with("APPEND ")
                || c.starts_with("UID STORE ")
                || c.starts_with("UID MOVE ")),
            "must not write after failed LIST ({mode:?}): {log:?}"
        );
    }
}

async fn handle_encoding_write_imap_conn<S>(
    tls: S,
    cmd_log: Arc<Mutex<Vec<String>>>,
    utf8_accept: bool,
    gmail: bool,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(tls);
    let mut cap_tokens = vec!["IMAP4rev1", "MOVE"];
    if utf8_accept {
        cap_tokens.push("ENABLE");
        cap_tokens.push("UTF8=ACCEPT");
    }
    if gmail {
        cap_tokens.push("X-GM-EXT-1");
    }
    let caps = cap_tokens.join(" ");
    let _ = reader
        .get_mut()
        .write_all(format!("* OK [CAPABILITY {caps}] Mock\r\n").as_bytes())
        .await;

    let mut line = String::new();
    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line).await else {
            break;
        };
        if n == 0 {
            break;
        }
        let Some((tag_raw, rest)) = line.trim().split_once(' ') else {
            continue;
        };
        let tag = tag_raw.to_string();
        let upper = rest.to_ascii_uppercase();
        if let Ok(mut g) = cmd_log.lock() {
            g.push(rest.to_string());
        }

        let reply = if upper.starts_with("LOGIN ") {
            format!("{tag} OK LOGIN ok\r\n")
        } else if upper == "CAPABILITY" {
            format!("* CAPABILITY {caps}\r\n{tag} OK CAPABILITY ok\r\n")
        } else if utf8_accept && upper == "ENABLE UTF8=ACCEPT" {
            format!("* ENABLED UTF8=ACCEPT\r\n{tag} OK ENABLE ok\r\n")
        } else if upper.starts_with("LIST ") {
            if utf8_accept {
                format!(
                    "* LIST (\\Drafts) \"/\" \"Entwürfe\"\r\n\
                     * LIST (\\Archive) \"/\" \"Archive & More\"\r\n\
                     * LIST (\\All) \"/\" \"[Gmail]/日本語\"\r\n\
                     {tag} OK LIST ok\r\n"
                )
            } else {
                format!(
                    "* LIST (\\Drafts) \"/\" \"[Gmail]/Entw&APw-rfe\"\r\n\
                     * LIST (\\Archive) \"/\" \"Archive &- More\"\r\n\
                     * LIST (\\All) \"/\" \"[Gmail]/&ZeVnLIqe-\"\r\n\
                     {tag} OK LIST ok\r\n"
                )
            }
        } else if upper.starts_with("APPEND ") {
            let lit_len: usize = upper
                .rsplit_once('{')
                .and_then(|(_, r)| r.strip_suffix('}'))
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let _ = reader.get_mut().write_all(b"+ Ready\r\n").await;
            let mut buf = vec![0u8; lit_len];
            let _ = reader.read_exact(&mut buf).await;
            let mut trailing = String::new();
            let _ = reader.read_line(&mut trailing).await;
            format!("{tag} OK APPEND ok\r\n")
        } else if upper.starts_with("SELECT ") {
            format!("* 1 EXISTS\r\n{tag} OK [READ-WRITE] SELECT ok\r\n")
        } else if upper.starts_with("UID STORE ")
            || upper.starts_with("UID MOVE ")
            || upper.starts_with("UID COPY ")
        {
            format!("{tag} OK done\r\n")
        } else if upper == "LOGOUT" {
            let _ = reader
                .get_mut()
                .write_all(format!("* BYE\r\n{tag} OK LOGOUT\r\n").as_bytes())
                .await;
            break;
        } else {
            format!("{tag} BAD unsupported\r\n")
        };
        if reader.get_mut().write_all(reply.as_bytes()).await.is_err() {
            break;
        }
    }
}

async fn spawn_encoding_write_imap(
    utf8_accept: bool,
    gmail: bool,
) -> (ImapEndpoint, RootCertStore, Arc<Mutex<Vec<String>>>) {
    let (acceptor, roots) = test_tls_pair();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let commands = Arc::new(Mutex::new(Vec::<String>::new()));
    let cmd_log = Arc::clone(&commands);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let cmd_log = Arc::clone(&cmd_log);
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    handle_encoding_write_imap_conn(tls, cmd_log, utf8_accept, gmail).await;
                }
            });
        }
    });

    let ep = ImapEndpoint {
        host: "localhost".into(),
        port,
        use_tls: true,
        auth: AuthMethod::Password {
            username: "alice@example.com".into(),
            password: SecretString::new("secret"),
        },
    };
    (ep, roots, commands)
}

#[tokio::test]
async fn imap_write_uses_mutf7_without_utf8_accept() {
    let draft = OutboundEmail {
        from: "alice@example.com".into(),
        to: vec!["bob@example.com".into()],
        cc: Vec::new(),
        subject: "Unicode Folder Draft".into(),
        body: "Hello".into(),
        in_reply_to: None,
    };

    // 1. Non-UTF8 non-Gmail server: MUTF-7 decode on LIST + MUTF-7 encode on APPEND/SELECT/MOVE/COPY.
    let (ep1, roots1, cmds1) = spawn_encoding_write_imap(false, false).await;

    let (discovered_drafts, _) = create_draft_with_roots(&ep1, &draft, None, roots1.clone())
        .await
        .expect("discovered MUTF-7 drafts");
    assert_eq!(discovered_drafts, "[Gmail]/Entwürfe");

    let (explicit_drafts, _) =
        create_draft_with_roots(&ep1, &draft, Some("Entwürfe"), roots1.clone())
            .await
            .expect("explicit MUTF-7 drafts");
    assert_eq!(explicit_drafts, "Entwürfe");

    // Self-move guard must match decoded "Archive & More" against caller UTF-8 "Archive & More".
    let already = triage_message_with_roots(
        &ep1,
        "Archive & More",
        42,
        &MailTriageAction::Archive { mark_read: true },
        roots1.clone(),
    )
    .await
    .expect("MUTF-7 self-move guard");
    assert_eq!(already, "marked as read (already in 'Archive & More')");

    let moved = triage_message_with_roots(
        &ep1,
        "INBOX",
        43,
        &MailTriageAction::Archive { mark_read: false },
        roots1.clone(),
    )
    .await
    .expect("MUTF-7 archive move");
    assert_eq!(moved, "archived to 'Archive & More'");

    let copied = triage_message_with_roots(
        &ep1,
        "INBOX",
        44,
        &MailTriageAction::AddLabel("Café".into()),
        roots1,
    )
    .await
    .expect("MUTF-7 UID COPY");
    assert_eq!(copied, "copied to folder 'Café'");

    {
        let log = cmds1.lock().expect("lock");
        assert!(
            !log.iter().any(|c| c == "ENABLE UTF8=ACCEPT"),
            "must not send ENABLE UTF8=ACCEPT when unsupported: {log:?}"
        );
        assert!(
            log.iter()
                .any(|c| c.starts_with("APPEND \"[Gmail]/Entw&APw-rfe\"")),
            "discovered Drafts must use MUTF-7 wire name: {log:?}"
        );
        assert!(
            log.iter().any(|c| c.starts_with("APPEND \"Entw&APw-rfe\"")),
            "explicit Drafts must be MUTF-7 encoded: {log:?}"
        );
        assert!(
            log.iter().any(|c| c == "SELECT \"Archive &- More\""),
            "SELECT must MUTF-7 encode ampersand: {log:?}"
        );
        assert!(
            !log.iter().any(|c| c.starts_with("UID MOVE 42")),
            "self-move guard must block UID MOVE when decoded Archive matches mailbox: {log:?}"
        );
        assert!(
            log.iter().any(|c| c == "UID MOVE 43 \"Archive &- More\""),
            "UID MOVE must send MUTF-7 wire name: {log:?}"
        );
        assert!(
            log.iter().any(|c| c == "UID COPY 44 \"Caf&AOk-\""),
            "UID COPY must MUTF-7 encode non-ASCII target: {log:?}"
        );
    }
}

#[tokio::test]
async fn imap_write_gmail_mutf7_and_utf8_accept_negotiation() {
    let draft = OutboundEmail {
        from: "alice@example.com".into(),
        to: vec!["bob@example.com".into()],
        cc: Vec::new(),
        subject: "Unicode Folder Draft".into(),
        body: "Hello".into(),
        in_reply_to: None,
    };

    // 1. Non-UTF8 Gmail server: MUTF-7 encode SELECT + X-GM-LABELS + localized \All UID MOVE.
    let (ep2, roots2, cmds2) = spawn_encoding_write_imap(false, true).await;
    let labeled = triage_message_with_roots(
        &ep2,
        "R&D",
        55,
        &MailTriageAction::AddLabel("Café".into()),
        roots2.clone(),
    )
    .await
    .expect("Gmail MUTF-7 add_label");
    assert_eq!(labeled, "added Gmail label 'Café'");

    let gmail_archived = triage_message_with_roots(
        &ep2,
        "INBOX",
        56,
        &MailTriageAction::Archive { mark_read: false },
        roots2,
    )
    .await
    .expect("Gmail MUTF-7 archive");
    assert_eq!(gmail_archived, "archived to '[Gmail]/日本語'");

    {
        let log = cmds2.lock().expect("lock");
        assert!(
            log.iter().any(|c| c == "SELECT \"R&-D\""),
            "Gmail SELECT must MUTF-7 encode: {log:?}"
        );
        assert!(
            log.iter()
                .any(|c| c == "UID STORE 55 +X-GM-LABELS.SILENT (\"Caf&AOk-\")"),
            "Gmail X-GM-LABELS must MUTF-7 encode when UTF8=ACCEPT is inactive: {log:?}"
        );
        assert!(
            log.iter()
                .any(|c| c == "UID MOVE 56 \"[Gmail]/&ZeVnLIqe-\""),
            "Gmail archive UID MOVE must use wire MUTF-7 name: {log:?}"
        );
    }

    // 2. RFC 6855 UTF8=ACCEPT server: negotiates ENABLE UTF8=ACCEPT and sends direct UTF-8.
    let (ep3, roots3, cmds3) = spawn_encoding_write_imap(true, true).await;
    let (utf8_drafts, _) = create_draft_with_roots(&ep3, &draft, None, roots3.clone())
        .await
        .expect("UTF8=ACCEPT create_draft");
    assert_eq!(utf8_drafts, "Entwürfe");

    let utf8_arch = triage_message_with_roots(
        &ep3,
        "INBOX",
        66,
        &MailTriageAction::Archive { mark_read: true },
        roots3.clone(),
    )
    .await
    .expect("UTF8=ACCEPT archive");
    assert_eq!(utf8_arch, "marked as read and archived to '[Gmail]/日本語'");

    let utf8_lbl = triage_message_with_roots(
        &ep3,
        "Café",
        67,
        &MailTriageAction::AddLabel("R&D".into()),
        roots3,
    )
    .await
    .expect("UTF8=ACCEPT add_label");
    assert_eq!(utf8_lbl, "added Gmail label 'R&D'");

    {
        let log = cmds3.lock().expect("lock");
        assert!(
            log.iter().any(|c| c == "ENABLE UTF8=ACCEPT"),
            "must negotiate ENABLE UTF8=ACCEPT when supported: {log:?}"
        );
        assert!(
            log.iter().any(|c| c.starts_with("APPEND \"Entwürfe\"")),
            "APPEND must use raw UTF-8 when UTF8=ACCEPT enabled: {log:?}"
        );
        assert!(
            log.iter().any(|c| c == "UID MOVE 66 \"[Gmail]/日本語\""),
            "UID MOVE must use raw UTF-8 when UTF8=ACCEPT enabled: {log:?}"
        );
        assert!(
            log.iter().any(|c| c == "SELECT \"Café\""),
            "SELECT must use raw UTF-8 when UTF8=ACCEPT enabled: {log:?}"
        );
        assert!(
            log.iter()
                .any(|c| c == "UID STORE 67 +X-GM-LABELS.SILENT (\"R&D\")"),
            "X-GM-LABELS must use raw UTF-8 when UTF8=ACCEPT enabled: {log:?}"
        );
    }
}
