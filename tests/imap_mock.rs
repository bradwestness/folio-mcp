//! Loopback TLS IMAP integration test exercising `async-imap` + `rustls` + `XOAUTH2`/`LOGIN`
//! and verifying strictly read-only `EXAMINE` + `BODY.PEEK[...]` behavior across all OSes.

use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use folio_mcp::keyring_store;
use folio_mcp::mail::mime::MailSearchQuery;
use folio_mcp::mail::{
    list_mailboxes_with_roots, read_message_with_roots, read_thread_with_roots,
    search_messages_with_roots,
};
use folio_mcp::model::{AuthMethod, ImapEndpoint};
use folio_mcp::sanitize::SecretString;

const SAMPLE_RFC5322: &str = "From: Alice <alice@example.com>\r\n\
To: Bob <bob@example.com>\r\n\
Subject: Cross-Platform Test\r\n\
Date: Tue, 08 Dec 2026 08:00:00 +0000\r\n\
Message-ID: <cp-test-1@example.com>\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Hello from mock TLS IMAP!\r\n";

struct MockImapServer {
    port: u16,
    roots: RootCertStore,
    seen_commands: Arc<Mutex<Vec<String>>>,
}

async fn start_mock_imap_server() -> MockImapServer {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("generate self-signed cert");
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).expect("add test root cert");

    let server_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server TLS config");
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let port = listener.local_addr().expect("local_addr").port();
    let seen_commands = Arc::new(Mutex::new(Vec::new()));
    let log_ref = Arc::clone(&seen_commands);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let log_ref = Arc::clone(&log_ref);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                handle_imap_client(tls, log_ref).await;
            });
        }
    });

    MockImapServer {
        port,
        roots,
        seen_commands,
    }
}

async fn handle_imap_client<S>(stream: S, log_ref: Arc<Mutex<Vec<String>>>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    let _ = reader
        .get_mut()
        .write_all(b"* OK [CAPABILITY IMAP4rev1 AUTH=XOAUTH2] Mock IMAP ready\r\n")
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
        let trimmed = line.trim();
        let Some((tag_raw, rest)) = trimmed.split_once(' ') else {
            continue;
        };
        let tag = tag_raw.to_string();
        let upper = rest.to_ascii_uppercase();
        if let Ok(mut guard) = log_ref.lock() {
            guard.push(upper.clone());
        }

        let reply = if upper.starts_with("AUTHENTICATE XOAUTH2") {
            let _ = reader.get_mut().write_all(b"+ \r\n").await;
            line.clear();
            let _ = reader.read_line(&mut line).await;
            format!("{tag} OK XOAUTH2 authenticated\r\n")
        } else if upper.starts_with("LOGIN ") {
            format!("{tag} OK LOGIN authenticated\r\n")
        } else if upper == "CAPABILITY" {
            format!("* CAPABILITY IMAP4rev1 AUTH=XOAUTH2\r\n{tag} OK CAPABILITY completed\r\n")
        } else if upper.starts_with("LIST ") {
            format!(
                "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n\
                 * LIST (\\HasNoChildren \\Sent) \"/\" \"Sent\"\r\n\
                 {tag} OK LIST completed\r\n"
            )
        } else if upper.starts_with("EXAMINE ") {
            format!(
                "* 1 EXISTS\r\n\
                 * FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n\
                 {tag} OK [READ-ONLY] EXAMINE completed\r\n"
            )
        } else if upper.starts_with("UID SEARCH ") {
            format!("* SEARCH 101\r\n{tag} OK UID SEARCH completed\r\n")
        } else if upper.starts_with("UID FETCH ") {
            let len = SAMPLE_RFC5322.len();
            if upper.contains("HEADER.FIELDS") {
                format!(
                    "* 1 FETCH (UID 101 FLAGS (\\Seen) BODY[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)] {{{len}}}\r\n\
                     {SAMPLE_RFC5322})\r\n\
                     {tag} OK UID FETCH completed\r\n"
                )
            } else {
                format!(
                    "* 1 FETCH (UID 101 FLAGS (\\Seen) BODY[] {{{len}}}\r\n\
                     {SAMPLE_RFC5322})\r\n\
                     {tag} OK UID FETCH completed\r\n"
                )
            }
        } else if upper == "LOGOUT" {
            let _ = reader
                .get_mut()
                .write_all(format!("* BYE closing\r\n{tag} OK LOGOUT completed\r\n").as_bytes())
                .await;
            break;
        } else {
            format!("{tag} BAD Unsupported command\r\n")
        };

        if reader.get_mut().write_all(reply.as_bytes()).await.is_err() {
            break;
        }
    }
}

#[tokio::test]
async fn tls_imap_xoauth2_and_login_are_strictly_read_only() {
    let server = start_mock_imap_server().await;

    let oauth_ep = ImapEndpoint {
        host: "localhost".into(),
        port: server.port,
        use_tls: true,
        auth: AuthMethod::OAuth2Bearer {
            username: "tester@example.com".into(),
            access_token: SecretString::new("mock-access-token"),
        },
    };
    let mailboxes = list_mailboxes_with_roots(&oauth_ep, server.roots.clone())
        .await
        .expect("list_mailboxes over XOAUTH2");
    assert_eq!(mailboxes.len(), 2);
    assert_eq!(mailboxes[0].name, "INBOX");

    let login_ep = ImapEndpoint {
        host: "localhost".into(),
        port: server.port,
        use_tls: true,
        auth: AuthMethod::Password {
            username: "tester@example.com".into(),
            password: SecretString::new("mock-password"),
        },
    };
    let summaries = search_messages_with_roots(
        &login_ep,
        &MailSearchQuery {
            unread_only: false,
            ..MailSearchQuery::default()
        },
        10,
        server.roots.clone(),
    )
    .await
    .expect("search_messages over LOGIN");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].uid, 101);
    assert_eq!(summaries[0].subject, "Cross-Platform Test");

    let detail = read_message_with_roots(&oauth_ep, "INBOX", 101, 4096, server.roots)
        .await
        .expect("read_message");
    assert!(detail.body_text.contains("Hello from mock TLS IMAP!"));

    // Verify the client NEVER issued SELECT, STORE, or EXPUNGE, and bounded BODY.PEEK[] fetch.
    let commands = server.seen_commands.lock().expect("lock commands");
    assert!(commands.iter().any(|c| c.starts_with("EXAMINE ")));
    assert!(commands.iter().any(|c| c.contains("BODY.PEEK[]<0.")));
    assert!(!commands.iter().any(|c| c.starts_with("SELECT ")));
    assert!(!commands.iter().any(|c| c.contains("STORE ")));
    assert!(!commands.iter().any(|c| c.contains("EXPUNGE")));
}

async fn handle_unilateral_imap_client<S>(stream: S, saw_logout_srv: Arc<Mutex<bool>>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    let _ = reader
        .get_mut()
        .write_all(b"* OK [CAPABILITY IMAP4rev1] Mock IMAP\r\n")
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
        let Some((tag, rest)) = line.trim().split_once(' ') else {
            continue;
        };
        let upper = rest.to_ascii_uppercase();
        let reply = if upper.starts_with("LOGIN ") {
            format!("{tag} OK LOGIN ok\r\n")
        } else if upper == "CAPABILITY" {
            format!("* CAPABILITY IMAP4rev1 X-GM-EXT-1\r\n{tag} OK CAPABILITY\r\n")
        } else if upper.starts_with("EXAMINE ") {
            format!("* 5 EXISTS\r\n{tag} OK [READ-ONLY] EXAMINE\r\n")
        } else if upper.starts_with("UID SEARCH ") {
            format!("* SEARCH 42\r\n{tag} OK UID SEARCH\r\n")
        } else if upper.starts_with("UID FETCH ") {
            let len = SAMPLE_RFC5322.len();
            if upper.contains("HEADER.FIELDS") {
                format!(
                    "* 3 FETCH (FLAGS (\\Seen))\r\n\
                     * 4 FETCH (UID 999 FLAGS (\\Flagged))\r\n\
                     * 1 FETCH (UID 42 FLAGS (\\Seen))\r\n\
                     * 1 FETCH (UID 42 FLAGS (\\Seen) BODY[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)] {{{len}}}\r\n\
                     {SAMPLE_RFC5322})\r\n\
                     {tag} OK UID FETCH\r\n"
                )
            } else {
                format!(
                    "* 3 FETCH (FLAGS (\\Seen))\r\n\
                     * 1 FETCH (UID 42 FLAGS (\\Seen))\r\n\
                     * 1 FETCH (UID 42 FLAGS (\\Seen) BODY[]<0> {{{len}}}\r\n\
                     {SAMPLE_RFC5322})\r\n\
                     * 4 FETCH (UID 999 FLAGS (\\Flagged))\r\n\
                     {tag} OK UID FETCH\r\n"
                )
            }
        } else if upper == "LOGOUT" {
            if let Ok(mut g) = saw_logout_srv.lock() {
                *g = true;
            }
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
async fn imap_ignores_unilateral_fetch_frames_and_matches_requested_uid() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("generate self-signed cert");
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).expect("add test root cert");
    let server_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server TLS config");
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let saw_logout = Arc::new(Mutex::new(false));
    let saw_logout_srv = Arc::clone(&saw_logout);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let saw_logout_srv = Arc::clone(&saw_logout_srv);
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    handle_unilateral_imap_client(tls, saw_logout_srv).await;
                }
            });
        }
    });

    let ep = ImapEndpoint {
        host: "localhost".into(),
        port,
        use_tls: true,
        auth: AuthMethod::Password {
            username: "tester@example.com".into(),
            password: SecretString::new("pass"),
        },
    };
    let summaries = search_messages_with_roots(&ep, &MailSearchQuery::default(), 10, roots.clone())
        .await
        .expect("search_messages ignoring unilateral FETCH");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].uid, 42);
    assert_eq!(summaries[0].subject, "Cross-Platform Test");

    let detail = read_message_with_roots(&ep, "INBOX", 42, 4096, roots.clone())
        .await
        .expect("read_message ignoring unilateral FETCH");
    assert_eq!(detail.summary.uid, 42);
    assert!(detail.body_text.contains("Hello from mock TLS IMAP!"));

    let thread = read_thread_with_roots(&ep, "INBOX", "123456789", 10, 4096, roots)
        .await
        .expect("read_thread ignoring split flag-only FETCH frame for requested UID");
    assert_eq!(thread.len(), 1);
    assert_eq!(thread[0].summary.uid, 42);
    assert!(thread[0].body_text.contains("Hello from mock TLS IMAP!"));
    assert!(
        *saw_logout.lock().expect("lock"),
        "stream must be drained cleanly before LOGOUT"
    );
}

/// Exercises the real native OS keyring (macOS Keychain / Windows Credential Manager / Linux Secret Service).
/// Ignored by default locally so developer keyrings are never modified; enabled on CI runners.
#[test]
#[ignore = "touches native OS keyring; run explicitly via `cargo test -- --ignored keyring_roundtrip_smoke`"]
fn keyring_roundtrip_smoke() {
    let account = format!("folio-mcp-ci-smoke-{}", std::process::id());
    let expected = SecretString::new("ci-smoke-secret-value");
    keyring_store::set_secret(&account, "imap", &expected).expect("set_secret");
    let loaded = keyring_store::get_secret(&account, "imap").expect("get_secret");
    assert_eq!(loaded.expose(), expected.expose());
    keyring_store::delete_secret(&account, "imap").expect("delete_secret");
    assert!(keyring_store::get_secret(&account, "imap").is_err());
}
