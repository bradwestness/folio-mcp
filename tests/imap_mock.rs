//! Loopback TLS IMAP integration tests exercising `async-imap` + `rustls` + `XOAUTH2`/`LOGIN`,
//! read-only `EXAMINE` + bounded `BODY.PEEK[...]` invariants, tagged error/EOF handling,
//! Gmail `X-GM-THRID` / `X-GM-LABELS` split-frame merging, RFC 6855 / RFC 3501 UTF-8 search,
//! wire-read byte budgets, and overall operation deadlines.

use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use folio_mcp::error::FolioError;
use folio_mcp::keyring_store;
use folio_mcp::mail::mime::{MailSearchQuery, format_xoauth2_payload};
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

async fn spawn_tls_imap_server<F, Fut>(handler: F) -> (u16, RootCertStore)
where
    F: Fn(TlsStream<tokio::net::TcpStream>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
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
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let port = listener.local_addr().expect("local_addr").port();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                handler(tls).await;
            });
        }
    });

    (port, roots)
}

fn password_endpoint(port: u16) -> ImapEndpoint {
    ImapEndpoint {
        host: "localhost".into(),
        port,
        use_tls: true,
        auth: AuthMethod::Password {
            username: "tester@example.com".into(),
            password: SecretString::new("mock-password"),
        },
    }
}

async fn start_mock_imap_server() -> MockImapServer {
    let seen_commands = Arc::new(Mutex::new(Vec::new()));
    let log_ref = Arc::clone(&seen_commands);
    let (port, roots) = spawn_tls_imap_server(move |tls| {
        let log_ref = Arc::clone(&log_ref);
        async move {
            handle_imap_client(tls, log_ref).await;
        }
    })
    .await;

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
                    "* 1 FETCH (UID 101 FLAGS (\\Seen) BODY[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)]<0> {{{len}}}\r\n\
                     {SAMPLE_RFC5322})\r\n\
                     {tag} OK UID FETCH completed\r\n"
                )
            } else {
                format!(
                    "* 1 FETCH (UID 101 FLAGS (\\Seen) BODY[]<0> {{{len}}}\r\n\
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

    let login_ep = password_endpoint(server.port);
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

    // Verify strictly read-only commands and bounded BODY.PEEK[...] fetches.
    let commands = server.seen_commands.lock().expect("lock commands");
    assert!(commands.iter().any(|c| c.starts_with("EXAMINE ")));
    assert!(
        commands
            .iter()
            .any(|c| c
                .contains("BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)]<0.65536>")),
        "expected bounded header fetch query in {commands:?}"
    );
    assert!(commands.iter().any(|c| c.contains("BODY.PEEK[]<0.")));
    assert!(!commands.iter().any(|c| c.starts_with("SELECT ")));
    assert!(!commands.iter().any(|c| c.contains("STORE ")));
    assert!(!commands.iter().any(|c| c.contains("EXPUNGE")));
}

async fn handle_split_gmail_imap_client<S>(
    stream: S,
    saw_logout_srv: Arc<Mutex<bool>>,
    seen_commands: Arc<Mutex<Vec<String>>>,
) where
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
        if let Ok(mut g) = seen_commands.lock() {
            g.push(upper.clone());
        }
        let reply = if upper.starts_with("LOGIN ") {
            format!("{tag} OK LOGIN ok\r\n")
        } else if upper == "CAPABILITY" {
            format!("* CAPABILITY IMAP4rev1 X-GM-EXT-1\r\n{tag} OK CAPABILITY\r\n")
        } else if upper.starts_with("EXAMINE ") {
            format!("* 5 EXISTS\r\n{tag} OK [READ-ONLY] EXAMINE\r\n")
        } else if upper.starts_with("UID SEARCH ") {
            format!("* SEARCH 42\r\n{tag} OK UID SEARCH\r\n")
        } else if upper.starts_with("UID FETCH 999 ") {
            // Return only a UID-less FETCH frame to prove read_message refuses UID-less frames.
            let len = SAMPLE_RFC5322.len();
            format!(
                "* 1 FETCH (FLAGS (\\Seen) BODY[]<0> {{{len}}}\r\n\
                 {SAMPLE_RFC5322})\r\n\
                 {tag} OK UID FETCH\r\n"
            )
        } else if upper.starts_with("UID FETCH ") {
            let len = SAMPLE_RFC5322.len();
            // Frame 1 carries ONLY metadata (FLAGS, X-GM-THRID, X-GM-LABELS);
            // Frame 2 carries ONLY UID + BODY[...] to verify split-frame merging!
            if upper.contains("HEADER.FIELDS") {
                format!(
                    "* 3 FETCH (FLAGS (\\Seen))\r\n\
                     * 4 FETCH (UID 999 FLAGS (\\Flagged))\r\n\
                     * 1 FETCH (UID 42 FLAGS (\\Seen \\Flagged) X-GM-THRID 123456789 X-GM-LABELS (\\Inbox \"Work\"))\r\n\
                     * 1 FETCH (UID 42 BODY[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)]<0> {{{len}}}\r\n\
                     {SAMPLE_RFC5322})\r\n\
                     {tag} OK UID FETCH\r\n"
                )
            } else {
                format!(
                    "* 3 FETCH (FLAGS (\\Seen))\r\n\
                     * 1 FETCH (UID 42 FLAGS (\\Seen \\Flagged) X-GM-THRID 123456789 X-GM-LABELS (\\Inbox \"Work\"))\r\n\
                     * 1 FETCH (UID 42 BODY[]<0> {{{len}}}\r\n\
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
async fn imap_merges_split_fetch_frames_populates_gmail_thread_id_and_rejects_uidless_frames() {
    let saw_logout = Arc::new(Mutex::new(false));
    let saw_logout_srv = Arc::clone(&saw_logout);
    let commands = Arc::new(Mutex::new(Vec::new()));
    let cmd_srv = Arc::clone(&commands);

    let (port, roots) = spawn_tls_imap_server(move |tls| {
        let saw_logout_srv = Arc::clone(&saw_logout_srv);
        let cmd_srv = Arc::clone(&cmd_srv);
        async move {
            handle_split_gmail_imap_client(tls, saw_logout_srv, cmd_srv).await;
        }
    })
    .await;

    let ep = password_endpoint(port);

    let summaries = search_messages_with_roots(&ep, &MailSearchQuery::default(), 10, roots.clone())
        .await
        .expect("search_messages with split Gmail FETCH frames");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].uid, 42);
    assert_eq!(summaries[0].thread_id.as_deref(), Some("123456789"));
    assert_eq!(summaries[0].flags, vec!["Seen", "Flagged"]);
    assert_eq!(summaries[0].labels, vec!["\\Inbox", "Work"]);
    assert_eq!(summaries[0].subject, "Cross-Platform Test");

    let detail = read_message_with_roots(&ep, "INBOX", 42, 4096, roots.clone())
        .await
        .expect("read_message with split Gmail FETCH frames");
    assert_eq!(detail.summary.uid, 42);
    assert_eq!(detail.summary.thread_id.as_deref(), Some("123456789"));
    assert_eq!(detail.summary.flags, vec!["Seen", "Flagged"]);
    assert_eq!(detail.summary.labels, vec!["\\Inbox", "Work"]);
    assert!(detail.body_text.contains("Hello from mock TLS IMAP!"));

    // UID-less FETCH frame must NOT be accepted for requested UID 999.
    let missing = read_message_with_roots(&ep, "INBOX", 999, 4096, roots.clone())
        .await
        .expect_err("UID-less FETCH frame must not match requested UID");
    assert!(matches!(missing, FolioError::InvalidArgument(_)));

    let thread = read_thread_with_roots(&ep, "INBOX", "123456789", 10, 4096, roots.clone())
        .await
        .expect("read_thread merging split Gmail FETCH frames");
    assert_eq!(thread.len(), 1);
    assert_eq!(thread[0].summary.uid, 42);
    assert_eq!(thread[0].summary.thread_id.as_deref(), Some("123456789"));
    assert_eq!(thread[0].summary.flags, vec!["Seen", "Flagged"]);
    assert_eq!(thread[0].summary.labels, vec!["\\Inbox", "Work"]);
    assert!(thread[0].body_text.contains("Hello from mock TLS IMAP!"));
    assert!(
        *saw_logout.lock().expect("lock"),
        "stream must be drained cleanly before LOGOUT"
    );

    // Non-numeric (e.g., Outlook hex ConversationID), zero, and u64-overflow thread IDs must
    // still be rejected by IMAP before opening a connection.
    for invalid_tid in [
        "0",
        "18446744073709551616",
        "5B8E9A1234C567890ABCDEF123456789",
    ] {
        let err = read_thread_with_roots(&ep, "INBOX", invalid_tid, 10, 4096, roots.clone())
            .await
            .expect_err("IMAP read_thread must reject invalid Gmail X-GM-THRID");
        assert!(
            matches!(err, FolioError::InvalidArgument(_)),
            "expected InvalidArgument for {invalid_tid}, got {err:?}"
        );
    }

    let seen = commands.lock().expect("lock");
    assert!(seen.iter().any(|c| c.contains("X-GM-THRID")));
    assert!(!seen.iter().any(|c| c.contains("X-GM-MSGID")));
}

#[derive(Clone, Copy, Debug)]
enum FailureKind {
    TaggedNo,
    TaggedBad,
    PrematureEof,
}

#[derive(Clone, Copy, Debug)]
enum FailCommand {
    List,
    UidSearch,
    UidFetch,
}

async fn handle_failing_imap_client<S>(stream: S, target: FailCommand, kind: FailureKind)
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
        let is_target = match target {
            FailCommand::List => upper.starts_with("LIST "),
            FailCommand::UidSearch => upper.starts_with("UID SEARCH "),
            FailCommand::UidFetch => upper.starts_with("UID FETCH "),
        };
        if is_target {
            match kind {
                FailureKind::TaggedNo => {
                    let _ = reader
                        .get_mut()
                        .write_all(format!("{tag} NO [SERVERBUG] operation failed\r\n").as_bytes())
                        .await;
                }
                FailureKind::TaggedBad => {
                    let _ = reader
                        .get_mut()
                        .write_all(format!("{tag} BAD invalid command syntax\r\n").as_bytes())
                        .await;
                }
                FailureKind::PrematureEof => {
                    // Send a partial untagged line and drop the connection without tagged Done.
                    let partial = match target {
                        FailCommand::List => "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n",
                        FailCommand::UidSearch => "* SEARCH 101\r\n",
                        FailCommand::UidFetch => "* 1 FETCH (UID 101 FLAGS (\\Seen))\r\n",
                    };
                    let _ = reader.get_mut().write_all(partial.as_bytes()).await;
                    let _ = reader.get_mut().shutdown().await;
                }
            }
            break;
        }
        let reply = if upper.starts_with("LOGIN ") {
            format!("{tag} OK LOGIN ok\r\n")
        } else if upper == "CAPABILITY" {
            format!("* CAPABILITY IMAP4rev1\r\n{tag} OK CAPABILITY\r\n")
        } else if upper.starts_with("EXAMINE ") {
            format!("* 1 EXISTS\r\n{tag} OK [READ-ONLY] EXAMINE\r\n")
        } else if upper.starts_with("UID SEARCH ") {
            format!("* SEARCH 101\r\n{tag} OK UID SEARCH\r\n")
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
async fn imap_tagged_no_bad_and_premature_eof_return_protocol_errors() {
    for kind in [
        FailureKind::TaggedNo,
        FailureKind::TaggedBad,
        FailureKind::PrematureEof,
    ] {
        // LIST
        let (port, roots) = spawn_tls_imap_server(move |tls| async move {
            handle_failing_imap_client(tls, FailCommand::List, kind).await;
        })
        .await;
        let err = list_mailboxes_with_roots(&password_endpoint(port), roots)
            .await
            .expect_err(&format!("LIST {kind:?} must fail"));
        assert!(
            matches!(err, FolioError::Protocol(_)),
            "expected Protocol error for LIST {kind:?}, got {err:?}"
        );

        // UID SEARCH
        let (port, roots) = spawn_tls_imap_server(move |tls| async move {
            handle_failing_imap_client(tls, FailCommand::UidSearch, kind).await;
        })
        .await;
        let err = search_messages_with_roots(
            &password_endpoint(port),
            &MailSearchQuery::default(),
            10,
            roots,
        )
        .await
        .expect_err(&format!("UID SEARCH {kind:?} must fail"));
        assert!(
            matches!(err, FolioError::Protocol(_)),
            "expected Protocol error for UID SEARCH {kind:?}, got {err:?}"
        );

        // UID FETCH (both search_messages and read_message)
        let (port, roots) = spawn_tls_imap_server(move |tls| async move {
            handle_failing_imap_client(tls, FailCommand::UidFetch, kind).await;
        })
        .await;
        let ep = password_endpoint(port);
        let search_err =
            search_messages_with_roots(&ep, &MailSearchQuery::default(), 10, roots.clone())
                .await
                .expect_err(&format!("search UID FETCH {kind:?} must fail"));
        assert!(
            matches!(search_err, FolioError::Protocol(_)),
            "expected Protocol error for search UID FETCH {kind:?}, got {search_err:?}"
        );
        let read_err = read_message_with_roots(&ep, "INBOX", 101, 4096, roots)
            .await
            .expect_err(&format!("read_message UID FETCH {kind:?} must fail"));
        assert!(
            matches!(read_err, FolioError::Protocol(_)),
            "expected Protocol error for read_message UID FETCH {kind:?}, got {read_err:?}"
        );
    }
}

#[derive(Clone, Copy, Debug)]
enum Utf8ServerMode {
    EnableUtf8AcceptGmail,
    Rfc3501SyncLiterals,
    LiteralPlus,
}

async fn handle_utf8_search_client<S>(
    stream: S,
    mode: Utf8ServerMode,
    captured: Arc<Mutex<Vec<String>>>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    let _ = reader
        .get_mut()
        .write_all(b"* OK [CAPABILITY IMAP4rev1] Mock UTF8 IMAP\r\n")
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
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let Some((tag_raw, rest)) = trimmed.split_once(' ') else {
            continue;
        };
        let tag = tag_raw.to_string();
        let upper = rest.to_ascii_uppercase();
        if let Ok(mut g) = captured.lock() {
            g.push(rest.to_string());
        }

        let reply = if upper.starts_with("LOGIN ") {
            format!("{tag} OK LOGIN ok\r\n")
        } else if upper == "CAPABILITY" {
            let caps = match mode {
                Utf8ServerMode::EnableUtf8AcceptGmail => "IMAP4rev1 ENABLE UTF8=ACCEPT X-GM-EXT-1",
                Utf8ServerMode::Rfc3501SyncLiterals => "IMAP4rev1",
                Utf8ServerMode::LiteralPlus => "IMAP4rev1 LITERAL+",
            };
            format!("* CAPABILITY {caps}\r\n{tag} OK CAPABILITY\r\n")
        } else if upper == "ENABLE UTF8=ACCEPT" {
            format!("* ENABLED UTF8=ACCEPT\r\n{tag} OK ENABLE completed\r\n")
        } else if upper.starts_with("EXAMINE ") {
            format!("* 1 EXISTS\r\n{tag} OK [READ-ONLY] EXAMINE\r\n")
        } else if upper.starts_with("UID SEARCH ") {
            // Read synchronizing or non-synchronizing literal continuations.
            let mut cur = rest.to_string();
            while let Some(open) = cur.rfind('{') {
                let Some(close) = cur[open..].find('}') else {
                    break;
                };
                if open + close + 1 != cur.len() {
                    break;
                }
                let spec = &cur[open + 1..open + close];
                let non_sync = spec.ends_with('+');
                let len_str = spec.trim_end_matches('+');
                let Ok(lit_len) = len_str.parse::<usize>() else {
                    break;
                };
                if !non_sync {
                    let _ = reader.get_mut().write_all(b"+ Ready\r\n").await;
                }
                let mut lit_buf = vec![0u8; lit_len];
                if reader.read_exact(&mut lit_buf).await.is_err() {
                    return;
                }
                let lit_str = String::from_utf8_lossy(&lit_buf).to_string();
                let mut tail = String::new();
                if reader.read_line(&mut tail).await.is_err() {
                    return;
                }
                let tail_trimmed = tail.trim_end_matches(['\r', '\n']);
                if let Ok(mut g) = captured.lock() {
                    g.push(format!("LITERAL:{lit_str}|TAIL:{tail_trimmed}"));
                }
                cur = tail_trimmed.to_string();
            }
            format!("* SEARCH 101\r\n{tag} OK UID SEARCH\r\n")
        } else if upper.starts_with("UID FETCH ") {
            let len = SAMPLE_RFC5322.len();
            format!(
                "* 1 FETCH (UID 101 FLAGS (\\Seen) BODY[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID)]<0> {{{len}}}\r\n\
                 {SAMPLE_RFC5322})\r\n\
                 {tag} OK UID FETCH\r\n"
            )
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
async fn imap_non_ascii_search_uses_enable_utf8_accept_or_charset_utf8_literals() {
    let query = MailSearchQuery {
        mailbox: Some("INBOX".into()),
        query: Some("café".into()),
        from: Some("Müller".into()),
        subject: None,
        since: None,
        unread_only: false,
    };

    // 1. Server with ENABLE + UTF8=ACCEPT + X-GM-EXT-1 negotiates ENABLE UTF8=ACCEPT first.
    let log1 = Arc::new(Mutex::new(Vec::new()));
    let log1_srv = Arc::clone(&log1);
    let (port, roots) = spawn_tls_imap_server(move |tls| {
        let log1_srv = Arc::clone(&log1_srv);
        async move {
            handle_utf8_search_client(tls, Utf8ServerMode::EnableUtf8AcceptGmail, log1_srv).await;
        }
    })
    .await;
    let res = search_messages_with_roots(&password_endpoint(port), &query, 10, roots)
        .await
        .expect("ENABLE UTF8=ACCEPT search");
    assert_eq!(res.len(), 1);
    let cmds1 = log1.lock().expect("lock").clone();
    let enable_idx = cmds1
        .iter()
        .position(|c| c == "ENABLE UTF8=ACCEPT")
        .expect("must send ENABLE UTF8=ACCEPT");
    let search_idx = cmds1
        .iter()
        .position(|c| c.starts_with("UID SEARCH X-GM-RAW "))
        .expect("must send UTF-8 quoted X-GM-RAW");
    assert!(enable_idx < search_idx);
    assert!(cmds1[search_idx].contains("café"));
    assert!(cmds1[search_idx].contains(r#"from:\"Müller\""#));

    // 2. Standard RFC 3501 server without UTF8=ACCEPT uses CHARSET UTF-8 + synchronizing literals.
    let log2 = Arc::new(Mutex::new(Vec::new()));
    let log2_srv = Arc::clone(&log2);
    let (port, roots) = spawn_tls_imap_server(move |tls| {
        let log2_srv = Arc::clone(&log2_srv);
        async move {
            handle_utf8_search_client(tls, Utf8ServerMode::Rfc3501SyncLiterals, log2_srv).await;
        }
    })
    .await;
    let res = search_messages_with_roots(&password_endpoint(port), &query, 10, roots)
        .await
        .expect("RFC 3501 CHARSET UTF-8 literal search");
    assert_eq!(res.len(), 1);
    let cmds2 = log2.lock().expect("lock").clone();
    assert!(
        cmds2
            .iter()
            .any(|c| c == "UID SEARCH CHARSET UTF-8 FROM {7}"),
        "expected synchronizing literal header in {cmds2:?}"
    );
    assert!(
        cmds2.iter().any(|c| c == "LITERAL:Müller|TAIL: TEXT {5}"),
        "expected first UTF-8 literal in {cmds2:?}"
    );
    assert!(
        cmds2.iter().any(|c| c == "LITERAL:café|TAIL:"),
        "expected second UTF-8 literal in {cmds2:?}"
    );

    // 3. Server with LITERAL+ uses non-synchronizing {len+} literals without waiting for '+ '.
    let log3 = Arc::new(Mutex::new(Vec::new()));
    let log3_srv = Arc::clone(&log3);
    let (port, roots) = spawn_tls_imap_server(move |tls| {
        let log3_srv = Arc::clone(&log3_srv);
        async move {
            handle_utf8_search_client(tls, Utf8ServerMode::LiteralPlus, log3_srv).await;
        }
    })
    .await;
    let res = search_messages_with_roots(&password_endpoint(port), &query, 10, roots)
        .await
        .expect("LITERAL+ UTF-8 search");
    assert_eq!(res.len(), 1);
    let cmds3 = log3.lock().expect("lock").clone();
    assert!(
        cmds3
            .iter()
            .any(|c| c == "UID SEARCH CHARSET UTF-8 FROM {7+}"),
        "expected LITERAL+ non-sync literal in {cmds3:?}"
    );
}

#[tokio::test]
async fn imap_rejects_oversized_wire_response() {
    // Oversized wire response (> 4 MiB LIST budget) is rejected by BoundedReadStream.
    let (port, roots) = spawn_tls_imap_server(|tls| async move {
        let mut reader = BufReader::new(tls);
        let _ = reader
            .get_mut()
            .write_all(b"* OK [CAPABILITY IMAP4rev1] Mock\r\n")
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
            if upper.starts_with("LOGIN ") {
                let _ = reader
                    .get_mut()
                    .write_all(format!("{tag} OK LOGIN\r\n").as_bytes())
                    .await;
            } else if upper == "CAPABILITY" {
                let _ = reader
                    .get_mut()
                    .write_all(format!("* CAPABILITY IMAP4rev1\r\n{tag} OK CAP\r\n").as_bytes())
                    .await;
            } else if upper.starts_with("LIST ") {
                // Stream 5 MiB of LIST payload exceeding the 4 MiB budget.
                let chunk = format!(
                    "* LIST (\\HasNoChildren) \"/\" \"{}\"\r\n",
                    "M".repeat(4096)
                );
                for _ in 0..1300 {
                    if reader.get_mut().write_all(chunk.as_bytes()).await.is_err() {
                        break;
                    }
                }
                break;
            }
        }
    })
    .await;

    let err = list_mailboxes_with_roots(&password_endpoint(port), roots)
        .await
        .expect_err("oversized LIST response must be rejected");
    assert!(
        err.to_string().contains("maximum byte budget"),
        "expected byte budget error, got: {err}"
    );
}

#[tokio::test]
async fn imap_clamps_search_limit_to_hard_max_results() {
    // search_messages_with_roots clamps caller limit to HARD_MAX_RESULTS (100).
    let fetched_uid_count = Arc::new(Mutex::new(0usize));
    let count_srv = Arc::clone(&fetched_uid_count);
    let (port, roots) = spawn_tls_imap_server(move |tls| {
        let count_srv = Arc::clone(&count_srv);
        async move {
            let mut reader = BufReader::new(tls);
            let _ = reader
                .get_mut()
                .write_all(b"* OK [CAPABILITY IMAP4rev1] Mock\r\n")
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
                    format!("{tag} OK LOGIN\r\n")
                } else if upper == "CAPABILITY" {
                    format!("* CAPABILITY IMAP4rev1\r\n{tag} OK CAP\r\n")
                } else if upper.starts_with("EXAMINE ") {
                    format!("* 150 EXISTS\r\n{tag} OK EXAMINE\r\n")
                } else if upper.starts_with("UID SEARCH ") {
                    let uids: String = (1..=150)
                        .map(|u| u.to_string())
                        .collect::<Vec<_>>()
                        .join(" ");
                    format!("* SEARCH {uids}\r\n{tag} OK SEARCH\r\n")
                } else if upper.starts_with("UID FETCH ") {
                    if let Some(uid_set) = rest.split_whitespace().nth(2)
                        && let Ok(mut g) = count_srv.lock()
                    {
                        *g = uid_set.split(',').count();
                    }
                    format!("{tag} OK FETCH\r\n")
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
    })
    .await;

    let _ = search_messages_with_roots(
        &password_endpoint(port),
        &MailSearchQuery::default(),
        500,
        roots,
    )
    .await
    .expect("search with clamped limit");
    assert_eq!(
        *fetched_uid_count.lock().expect("lock"),
        100,
        "search_messages_with_roots must clamp limit to HARD_MAX_RESULTS (100)"
    );
}

#[tokio::test(start_paused = true)]
async fn imap_slow_drip_stream_hits_overall_operation_deadline() {
    let (port, roots) = spawn_tls_imap_server(|tls| async move {
        let mut reader = BufReader::new(tls);
        let _ = reader
            .get_mut()
            .write_all(b"* OK [CAPABILITY IMAP4rev1] Slow Mock\r\n")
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
            if upper.starts_with("LOGIN ") {
                let _ = reader
                    .get_mut()
                    .write_all(format!("{tag} OK LOGIN\r\n").as_bytes())
                    .await;
            } else if upper == "CAPABILITY" {
                let _ = reader
                    .get_mut()
                    .write_all(format!("* CAPABILITY IMAP4rev1\r\n{tag} OK CAP\r\n").as_bytes())
                    .await;
            } else if upper.starts_with("LIST ") {
                // Drip one LIST frame every 10s (under the 20s per-command timeout);
                // the 45s overall operation deadline must abort the stream deterministically.
                for i in 0..20 {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    let frame = format!("* LIST (\\HasNoChildren) \"/\" \"Folder{i}\"\r\n");
                    if reader.get_mut().write_all(frame.as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = reader.get_mut().flush().await;
                }
                break;
            }
        }
    })
    .await;

    let err = list_mailboxes_with_roots(&password_endpoint(port), roots)
        .await
        .expect_err("slow-drip LIST must hit overall operation deadline");
    assert!(
        matches!(err, FolioError::Protocol(ref msg) if msg.contains("timed out")),
        "expected timeout Protocol error, got: {err:?}"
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

#[derive(Clone)]
struct SharedLogBuffer(Arc<Mutex<Vec<u8>>>);

impl io::Write for SharedLogBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Ok(mut guard) = self.0.lock() {
            guard.extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

async fn handle_echoing_auth_client<S>(stream: S, pw: String, tok: String, b64: String)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    let _ = reader
        .get_mut()
        .write_all(b"* OK [CAPABILITY IMAP4rev1 AUTH=XOAUTH2] Echoing Auth Server\r\n")
        .await;
    let mut line = String::new();
    while let Ok(n) = reader.read_line(&mut line).await {
        if n == 0 {
            break;
        }
        let Some((tag_raw, rest)) = line.trim().split_once(' ') else {
            line.clear();
            continue;
        };
        let tag = tag_raw.to_string();
        let upper = rest.to_ascii_uppercase();
        let reply = if upper.starts_with("LOGIN ") {
            format!("{tag} NO bad credentials for password {pw}\r\n")
        } else if upper.starts_with("AUTHENTICATE XOAUTH2") {
            let _ = reader.get_mut().write_all(b"+ \r\n").await;
            line.clear();
            let _ = reader.read_line(&mut line).await;
            format!("{tag} BAD invalid token {tok} payload {b64}\r\n")
        } else {
            format!("{tag} BAD unsupported\r\n")
        };
        let _ = reader.get_mut().write_all(reply.as_bytes()).await;
        break;
    }
}

#[tokio::test]
async fn imap_auth_never_leaks_credentials_in_errors_or_trace_logs() {
    // Compile-time guarantee: `log::trace!` wire dumps in `async-imap` are compiled out.
    assert!(
        log::STATIC_MAX_LEVEL < log::LevelFilter::Trace,
        "log::STATIC_MAX_LEVEL must exclude trace so async-imap cannot dump LOGIN/XOAUTH2 bytes"
    );

    let secret_pw = "s3cr3t-login-pw-9911";
    let secret_tok = "ya29.s3cr3t-oauth-tok-7744";
    let xoauth_b64 = BASE64.encode(format_xoauth2_payload("tester@example.com", secret_tok));

    let pw_srv = secret_pw.to_string();
    let tok_srv = secret_tok.to_string();
    let b64_srv = xoauth_b64.clone();
    let (port, roots) = spawn_tls_imap_server(move |tls| {
        handle_echoing_auth_client(tls, pw_srv.clone(), tok_srv.clone(), b64_srv.clone())
    })
    .await;

    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let writer_buf = SharedLogBuffer(Arc::clone(&captured));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer_buf.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let pw_ep = ImapEndpoint {
        host: "localhost".into(),
        port,
        use_tls: true,
        auth: AuthMethod::Password {
            username: "tester@example.com".into(),
            password: SecretString::new(secret_pw),
        },
    };
    let pw_err = list_mailboxes_with_roots(&pw_ep, roots.clone())
        .await
        .expect_err("echoing NO login must fail");
    assert!(!pw_err.to_string().contains(secret_pw));

    let oauth_ep = ImapEndpoint {
        host: "localhost".into(),
        port,
        use_tls: true,
        auth: AuthMethod::OAuth2Bearer {
            username: "tester@example.com".into(),
            access_token: SecretString::new(secret_tok),
        },
    };
    let oauth_err = list_mailboxes_with_roots(&oauth_ep, roots)
        .await
        .expect_err("echoing BAD XOAUTH2 must fail");
    let oauth_err_msg = oauth_err.to_string();
    assert!(!oauth_err_msg.contains(secret_tok));
    assert!(!oauth_err_msg.contains(&xoauth_b64));

    // Also exercise a successful session under TRACE subscriber and verify zero secret leakage.
    let ok_server = start_mock_imap_server().await;
    let ok_pw_ep = ImapEndpoint {
        host: "localhost".into(),
        port: ok_server.port,
        use_tls: true,
        auth: AuthMethod::Password {
            username: "tester@example.com".into(),
            password: SecretString::new(secret_pw),
        },
    };
    let _ = list_mailboxes_with_roots(&ok_pw_ep, ok_server.roots.clone())
        .await
        .expect("ok login");
    let ok_oauth_ep = ImapEndpoint {
        host: "localhost".into(),
        port: ok_server.port,
        use_tls: true,
        auth: AuthMethod::OAuth2Bearer {
            username: "tester@example.com".into(),
            access_token: SecretString::new(secret_tok),
        },
    };
    let _ = list_mailboxes_with_roots(&ok_oauth_ep, ok_server.roots)
        .await
        .expect("ok xoauth2");

    let logs = String::from_utf8_lossy(&captured.lock().expect("lock logs")).to_string();
    assert!(!logs.contains(secret_pw), "LOGIN password leaked in logs");
    assert!(!logs.contains(secret_tok), "XOAUTH2 token leaked in logs");
    assert!(!logs.contains(&xoauth_b64), "XOAUTH2 base64 leaked in logs");
}

#[tokio::test]
async fn imap_list_mailboxes_sanitizes_and_bounds_untrusted_metadata() {
    let (port, roots) = spawn_tls_imap_server(|tls| async move {
        let mut reader = BufReader::new(tls);
        let _ = reader
            .get_mut()
            .write_all(b"* OK [CAPABILITY IMAP4rev1 ENABLE UTF8=ACCEPT] Mock\r\n")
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
                format!("{tag} OK LOGIN\r\n")
            } else if upper == "CAPABILITY" {
                format!("* CAPABILITY IMAP4rev1 ENABLE UTF8=ACCEPT\r\n{tag} OK CAP\r\n")
            } else if upper == "ENABLE UTF8=ACCEPT" {
                format!("* ENABLED UTF8=ACCEPT\r\n{tag} OK ENABLE\r\n")
            } else if upper.starts_with("LIST ") {
                let tag_smuggle = "\u{E0049}\u{E0047}\u{E004E}\u{E004F}\u{E0052}\u{E0045}";
                let evil_name = format!(
                    "Shared\u{202E}{tag_smuggle}\r\nInjected {}",
                    "X".repeat(1200)
                );
                let evil_delim = format!("/\u{202E}{}", "d".repeat(40));
                let evil_attrs: String = (0..64)
                    .map(|i| format!("\\Ext{i}_{}", "A".repeat(200)))
                    .collect::<Vec<_>>()
                    .join(" ");
                format!(
                    "* LIST ({evil_attrs}) \"{evil_delim}\" {{{}}}\r\n{evil_name}\r\n\
                     {tag} OK LIST\r\n",
                    evil_name.len()
                )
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
    })
    .await;

    let mailboxes = list_mailboxes_with_roots(&password_endpoint(port), roots)
        .await
        .expect("sanitized list_mailboxes");
    assert_eq!(mailboxes.len(), 1);
    let mb = &mailboxes[0];
    assert!(!mb.name.contains('\u{E0049}'));
    assert!(!mb.name.contains('\u{202E}'));
    assert!(!mb.name.contains('\r'));
    assert!(!mb.name.contains('\n'));
    assert!(mb.name.starts_with("Shared Injected "));
    assert!(mb.name.chars().count() < 600);

    let delim = mb.delimiter.as_deref().expect("delimiter");
    assert!(!delim.contains('\u{202E}'));
    assert!(delim.chars().count() < 80);

    assert!(mb.attributes.len() <= 32);
    for attr in &mb.attributes {
        assert!(attr.chars().count() < 200);
        assert!(!attr.contains('\n'));
    }
}

async fn handle_mailbox_encoding_client<S>(
    stream: S,
    utf8_accept: bool,
    cmds_srv: Arc<Mutex<Vec<String>>>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    let greeting = if utf8_accept {
        b"* OK [CAPABILITY IMAP4rev1 ENABLE UTF8=ACCEPT] RFC6855 Mock\r\n".as_slice()
    } else {
        b"* OK [CAPABILITY IMAP4rev1] RFC3501 Mock\r\n".as_slice()
    };
    let _ = reader.get_mut().write_all(greeting).await;

    let mut line = String::new();
    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line).await else {
            break;
        };
        if n == 0 {
            break;
        }
        let Some((tag, rest)) = line.trim_end_matches(['\r', '\n']).split_once(' ') else {
            continue;
        };
        if let Ok(mut g) = cmds_srv.lock() {
            g.push(rest.to_string());
        }
        let upper = rest.to_ascii_uppercase();
        let reply = if upper.starts_with("LOGIN ") {
            format!("{tag} OK LOGIN\r\n")
        } else if upper == "CAPABILITY" {
            let caps = if utf8_accept {
                "IMAP4rev1 ENABLE UTF8=ACCEPT"
            } else {
                "IMAP4rev1"
            };
            format!("* CAPABILITY {caps}\r\n{tag} OK CAP\r\n")
        } else if utf8_accept && upper == "ENABLE UTF8=ACCEPT" {
            format!("* ENABLED UTF8=ACCEPT\r\n{tag} OK ENABLE\r\n")
        } else if upper.starts_with("LIST ") {
            if utf8_accept {
                format!(
                    "* LIST (\\HasNoChildren) \"/\" \"Büro\"\r\n\
                     * LIST (\\HasNoChildren) \"/\" \"R&D\"\r\n\
                     {tag} OK LIST\r\n"
                )
            } else {
                format!(
                    "* LIST (\\HasNoChildren) \"/\" \"B&APw-ro\"\r\n\
                     * LIST (\\HasNoChildren) \"/\" \"R&-D\"\r\n\
                     {tag} OK LIST\r\n"
                )
            }
        } else if (!utf8_accept && (rest == "EXAMINE \"B&APw-ro\"" || rest == "EXAMINE \"R&-D\""))
            || (utf8_accept && (rest == "EXAMINE \"Büro\"" || rest == "EXAMINE \"R&D\""))
        {
            format!("* 1 EXISTS\r\n{tag} OK [READ-ONLY] EXAMINE\r\n")
        } else if upper.starts_with("EXAMINE ") {
            format!("{tag} BAD invalid mailbox encoding\r\n")
        } else if upper.starts_with("UID FETCH ") {
            let len = SAMPLE_RFC5322.len();
            format!(
                "* 1 FETCH (UID 101 FLAGS (\\Seen) BODY[]<0> {{{len}}}\r\n\
                 {SAMPLE_RFC5322})\r\n\
                 {tag} OK FETCH\r\n"
            )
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
async fn imap_mutf7_and_utf8_accept_mailbox_roundtrip_and_validation() {
    // 1. Standard RFC 3501 server without UTF8=ACCEPT uses Modified UTF-7 on the wire.
    let cmds_mutf7 = Arc::new(Mutex::new(Vec::<String>::new()));
    let cmds_mutf7_srv = Arc::clone(&cmds_mutf7);
    let (port1, roots1) = spawn_tls_imap_server(move |tls| {
        handle_mailbox_encoding_client(tls, false, Arc::clone(&cmds_mutf7_srv))
    })
    .await;

    let ep1 = password_endpoint(port1);
    let mbs1 = list_mailboxes_with_roots(&ep1, roots1.clone())
        .await
        .expect("MUTF-7 LIST");
    let names1: Vec<&str> = mbs1.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names1, vec!["Büro", "R&D"]);

    let msg_buro = read_message_with_roots(&ep1, "Büro", 101, 4096, roots1.clone())
        .await
        .expect("MUTF-7 EXAMINE Büro");
    assert_eq!(msg_buro.summary.mailbox, "Büro");

    let msg_rd = read_message_with_roots(&ep1, "R&D", 101, 4096, roots1.clone())
        .await
        .expect("MUTF-7 EXAMINE R&D");
    assert_eq!(msg_rd.summary.mailbox, "R&D");

    let sent1 = cmds_mutf7.lock().expect("lock").clone();
    assert!(sent1.iter().any(|c| c == "EXAMINE \"B&APw-ro\""));
    assert!(sent1.iter().any(|c| c == "EXAMINE \"R&-D\""));

    // 2. RFC 6855 server with ENABLE UTF8=ACCEPT uses direct UTF-8 on LIST and EXAMINE.
    let cmds_utf8 = Arc::new(Mutex::new(Vec::<String>::new()));
    let cmds_utf8_srv = Arc::clone(&cmds_utf8);
    let (port2, roots2) = spawn_tls_imap_server(move |tls| {
        handle_mailbox_encoding_client(tls, true, Arc::clone(&cmds_utf8_srv))
    })
    .await;

    let ep2 = password_endpoint(port2);
    let mbs2 = list_mailboxes_with_roots(&ep2, roots2.clone())
        .await
        .expect("UTF8=ACCEPT LIST");
    let names2: Vec<&str> = mbs2.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names2, vec!["Büro", "R&D"]);

    let _ = read_message_with_roots(&ep2, "Büro", 101, 4096, roots2)
        .await
        .expect("UTF8=ACCEPT EXAMINE Büro");
    let sent2 = cmds_utf8.lock().expect("lock").clone();
    assert!(sent2.iter().any(|c| c == "EXAMINE \"Büro\""));

    // 3. Reject empty and control-character mailbox names before sending EXAMINE.
    for bad_mb in ["", "IN\x07BOX", "IN\tBOX", "IN\r\nBOX", "IN\0BOX"] {
        let err = read_message_with_roots(&ep1, bad_mb, 101, 4096, roots1.clone())
            .await
            .expect_err(&format!("invalid mailbox {bad_mb:?} must fail"));
        assert!(matches!(err, FolioError::InvalidArgument(_)));
    }
}

async fn handle_list_raw_reply_client<S>(stream: S, list_reply: Vec<u8>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    let _ = reader
        .get_mut()
        .write_all(b"* OK [CAPABILITY IMAP4rev1] Mock\r\n")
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
        if upper.starts_with("LOGIN ") {
            let _ = reader
                .get_mut()
                .write_all(format!("{tag} OK LOGIN\r\n").as_bytes())
                .await;
        } else if upper == "CAPABILITY" {
            let _ = reader
                .get_mut()
                .write_all(format!("* CAPABILITY IMAP4rev1\r\n{tag} OK CAP\r\n").as_bytes())
                .await;
        } else if upper.starts_with("LIST ") {
            let rendered = replace_bytes(&list_reply, b"{TAG}", tag.as_bytes());
            let _ = reader.get_mut().write_all(&rendered).await;
            let _ = reader.get_mut().shutdown().await;
            break;
        }
    }
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i..].starts_with(needle) {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

#[tokio::test]
async fn imap_rejects_forged_oversized_literal_header_and_allows_literal_like_body() {
    // 1. Forged 512 MiB literal header in ~35 bytes is rejected before async-imap pre-allocates.
    let (port, roots) = spawn_tls_imap_server(|tls| {
        handle_list_raw_reply_client(tls, b"* LIST () \"/\" {536800000}\r\n".to_vec())
    })
    .await;

    let err = list_mailboxes_with_roots(&password_endpoint(port), roots)
        .await
        .expect_err("forged oversized literal header must be rejected");
    assert!(
        err.to_string().contains("literal size exceeds"),
        "expected literal budget error, got: {err}"
    );

    // 2. Valid message body containing `{536800000}\r\n` must NOT false-positive.
    let tricky_body = "From: Alice <alice@example.com>\r\n\
To: Bob <bob@example.com>\r\n\
Subject: Literal Text In Body\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Here is an IMAP example:\r\n\
{536800000}\r\n\
Still completely safe.\r\n";

    let (port_ok, roots_ok) = spawn_tls_imap_server(move |tls| async move {
        let mut reader = BufReader::new(tls);
        let _ = reader
            .get_mut()
            .write_all(b"* OK [CAPABILITY IMAP4rev1] Mock {536800000}\r\n")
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
                format!("{tag} OK LOGIN\r\n")
            } else if upper == "CAPABILITY" {
                format!("* CAPABILITY IMAP4rev1\r\n{tag} OK CAP\r\n")
            } else if upper.starts_with("EXAMINE ") {
                format!("* 1 EXISTS\r\n{tag} OK [READ-ONLY] EXAMINE\r\n")
            } else if upper.starts_with("UID FETCH ") {
                let len = tricky_body.len();
                format!(
                    "* 1 FETCH (UID 7 FLAGS (\\Seen) BODY[]<0> {{{len}}}\r\n\
                     {tricky_body})\r\n\
                     {tag} OK FETCH {{536800000}}\r\n"
                )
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
    })
    .await;

    let detail = read_message_with_roots(&password_endpoint(port_ok), "INBOX", 7, 4096, roots_ok)
        .await
        .expect("valid body containing literal-like braces must succeed");
    assert!(detail.body_text.contains("{536800000}"));
}

#[tokio::test]
async fn imap_bounds_and_sanitizes_malformed_parse_errors_and_no_bad_text() {
    // 1. Oversized tagged NO with BiDi/Unicode-Tag/control chars is sanitized and bounded.
    let no_payload = format!(
        "{{TAG}} NO \u{202E}\u{E0049}\u{0007}bad {}\r\n",
        "Z".repeat(10_000)
    );
    let (port_no, roots_no) = spawn_tls_imap_server(move |tls| {
        handle_list_raw_reply_client(tls, no_payload.clone().into_bytes())
    })
    .await;

    let err_no = list_mailboxes_with_roots(&password_endpoint(port_no), roots_no)
        .await
        .expect_err("NO must fail");
    let msg_no = err_no.to_string();
    assert!(!msg_no.contains('\u{202E}'));
    assert!(!msg_no.contains('\u{E0049}'));
    assert!(!msg_no.contains('\u{0007}'));
    assert!(!msg_no.contains('\n'));
    assert!(msg_no.contains("truncated at 256 characters"));
    assert!(msg_no.chars().count() < 400, "NO error too long: {msg_no}");

    // 2. Oversized malformed wire frame triggering async-imap parse error dump is bounded & sanitized.
    let parse_payload = format!(
        "* INVALID_FRAME \u{202E}\u{E0049}{}\r\n",
        "Q".repeat(65_536)
    );
    let (port_parse, roots_parse) = spawn_tls_imap_server(move |tls| {
        handle_list_raw_reply_client(tls, parse_payload.clone().into_bytes())
    })
    .await;

    let err_parse = list_mailboxes_with_roots(&password_endpoint(port_parse), roots_parse)
        .await
        .expect_err("malformed frame must fail");
    let msg_parse = err_parse.to_string();
    assert!(!msg_parse.contains('\u{202E}'));
    assert!(!msg_parse.contains('\u{E0049}'));
    assert!(!msg_parse.contains('\n'));
    assert!(
        msg_parse.chars().count() < 400,
        "parse error was not bounded: {} chars",
        msg_parse.chars().count()
    );
}

#[tokio::test]
async fn imap_rejects_badcharset_forged_literals_on_greeting_tagged_and_continuation() {
    // 1. Greeting with `[BADCHARSET ({536800000}\r\n` and multi-literal BADCHARSET.
    for greeting in [
        &b"* OK [BADCHARSET ({536800000}\r\n"[..],
        &b"* OK [BADCHARSET ({1}\r\nx {536800000}\r\n"[..],
    ] {
        let payload = greeting.to_vec();
        let (port, roots) = spawn_tls_imap_server(move |mut tls| {
            let payload = payload.clone();
            async move {
                let _ = tls.write_all(&payload).await;
                let _ = tls.shutdown().await;
            }
        })
        .await;

        let err = list_mailboxes_with_roots(&password_endpoint(port), roots)
            .await
            .expect_err("forged BADCHARSET greeting literal must be rejected");
        assert!(
            err.to_string().contains("literal size exceeds"),
            "expected literal budget error, got: {err}"
        );
    }

    // 2. Tagged NO and continuation lines with `[BADCHARSET ({536800000}\r\n`.
    for reply in [
        &b"{TAG} NO [BADCHARSET ({536800000}\r\n"[..],
        &b"+ [BADCHARSET ({536800000}\r\n"[..],
        &b"+[BADCHARSET ({536800000}\r\n"[..],
    ] {
        let payload = reply.to_vec();
        let (port, roots) =
            spawn_tls_imap_server(move |tls| handle_list_raw_reply_client(tls, payload.clone()))
                .await;

        let err = list_mailboxes_with_roots(&password_endpoint(port), roots)
            .await
            .expect_err("forged BADCHARSET reply literal must be rejected");
        assert!(
            err.to_string().contains("literal size exceeds"),
            "expected literal budget error, got: {err}"
        );
    }
}

#[tokio::test]
async fn imap_rejects_non_ascii_after_resp_code_without_panicking_and_allows_valid_utf8() {
    // 1. Non-ASCII immediately after `]` in greeting must return Err (never panic imap-proto).
    for greeting in [
        &b"* OK [ALERT]\xc3\xa9\r\n"[..],
        &b"* OK [ALERT]\xff\r\n"[..],
        &b"* OK [PERMANENTFLAGS (OIB-Seen-[Gmail]/All)]\xff\r\n"[..],
    ] {
        let payload = greeting.to_vec();
        let (port, roots) = spawn_tls_imap_server(move |mut tls| {
            let payload = payload.clone();
            async move {
                let _ = tls.write_all(&payload).await;
                let _ = tls.shutdown().await;
            }
        })
        .await;

        let err = list_mailboxes_with_roots(&password_endpoint(port), roots)
            .await
            .expect_err("non-ASCII after resp-text-code must fail cleanly");
        assert!(
            err.to_string().contains("IMAP response code"),
            "expected response-code delimiter error, got: {err}"
        );
    }

    // 2. Tagged reply with non-ASCII immediately after `]` (`{TAG} NO [PARSE]\xc3\xa9\r\n`).
    let (port_tagged, roots_tagged) = spawn_tls_imap_server(|tls| {
        handle_list_raw_reply_client(tls, b"{TAG} NO [PARSE]\xc3\xa9\r\n".to_vec())
    })
    .await;
    let err_tagged = list_mailboxes_with_roots(&password_endpoint(port_tagged), roots_tagged)
        .await
        .expect_err("tagged non-ASCII after resp-text-code must fail cleanly");
    assert!(
        err_tagged.to_string().contains("IMAP response code"),
        "expected response-code delimiter error, got: {err_tagged}"
    );

    // 3. Valid UTF-8 text AFTER the SP delimiter (`* OK [READ-ONLY] Büro\r\n`) succeeds.
    let (port_ok, roots_ok) = spawn_tls_imap_server(|tls| async move {
        let mut reader = BufReader::new(tls);
        let _ = reader
            .get_mut()
            .write_all(b"* OK [CAPABILITY IMAP4rev1] B\xc3\xbcro\r\n")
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
                format!("{tag} OK LOGIN\r\n")
            } else if upper == "CAPABILITY" {
                format!("* CAPABILITY IMAP4rev1\r\n{tag} OK CAP\r\n")
            } else if upper.starts_with("LIST ") {
                format!("* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n{tag} OK [READ-ONLY] B\u{00fc}ro\r\n")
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
    })
    .await;

    let mailboxes = list_mailboxes_with_roots(&password_endpoint(port_ok), roots_ok)
        .await
        .expect("valid UTF-8 after SP following resp-text-code must succeed");
    assert_eq!(mailboxes.len(), 1);
    assert_eq!(mailboxes[0].name, "INBOX");
}

#[tokio::test]
async fn imap_rejects_internaldate_nil_without_panicking_and_allows_valid_internaldate_and_bodies()
{
    // 1. Greeting with `* 1 FETCH (INTERNALDATE NIL)` must fail cleanly instead of panicking.
    for greeting in [
        &b"* 1 FETCH (INTERNALDATE NIL)\r\n"[..],
        &b"* 1 FETCH (UID 101 internaldate nil)\r\n"[..],
        &b"* 1 FETCH (INTERNALDATE NILfoo)\r\n"[..],
        &b"* 1 FETCH (FOO (\"x) INTERNALDATE NIL)\r\n"[..],
    ] {
        let payload = greeting.to_vec();
        let (port, roots) = spawn_tls_imap_server(move |mut tls| {
            let payload = payload.clone();
            async move {
                let _ = tls.write_all(&payload).await;
                let _ = tls.shutdown().await;
            }
        })
        .await;

        let err = list_mailboxes_with_roots(&password_endpoint(port), roots)
            .await
            .expect_err("INTERNALDATE NIL greeting must fail cleanly");
        assert!(
            matches!(err, folio_mcp::error::FolioError::Protocol(_)),
            "expected Protocol error, got: {err:?}"
        );
        assert!(
            err.to_string().contains("INTERNALDATE"),
            "expected INTERNALDATE error, got: {err}"
        );
    }

    // 2. Unsolicited mid-session `* 1 FETCH (INTERNALDATE NIL)` during LIST must fail cleanly.
    let (port_mid, roots_mid) = spawn_tls_imap_server(|tls| {
        handle_list_raw_reply_client(
            tls,
            b"* 1 FETCH (UID 101 INTERNALDATE NIL)\r\n{TAG} OK LIST\r\n".to_vec(),
        )
    })
    .await;
    let err_mid = list_mailboxes_with_roots(&password_endpoint(port_mid), roots_mid)
        .await
        .expect_err("mid-session INTERNALDATE NIL must fail cleanly");
    assert!(
        err_mid.to_string().contains("INTERNALDATE"),
        "expected INTERNALDATE error, got: {err_mid}"
    );

    // 3. Valid quoted INTERNALDATE and literal body containing `INTERNALDATE NIL` succeed.
    let body = "From: a@example.com\r\nSubject: INTERNALDATE NIL\r\n\r\nBody says INTERNALDATE NIL safely.\r\n";
    let (port_ok, roots_ok) = spawn_tls_imap_server(move |tls| async move {
        let mut reader = BufReader::new(tls);
        let _ = reader
            .get_mut()
            .write_all(b"* OK [CAPABILITY IMAP4rev1] Mock\r\n")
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
                format!("{tag} OK LOGIN\r\n")
            } else if upper == "CAPABILITY" {
                format!("* CAPABILITY IMAP4rev1\r\n{tag} OK CAP\r\n")
            } else if upper.starts_with("EXAMINE ") {
                format!("* 1 EXISTS\r\n{tag} OK [READ-ONLY] EXAMINE\r\n")
            } else if upper.starts_with("UID FETCH ") {
                let len = body.len();
                format!(
                    "* 1 FETCH (UID 9 INTERNALDATE \"17-Jul-1996 02:44:25 -0700\" FLAGS (\\Seen) BODY[]<0> {{{len}}}\r\n\
                     {body})\r\n\
                     {tag} OK FETCH\r\n"
                )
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
    })
    .await;

    let detail = read_message_with_roots(&password_endpoint(port_ok), "INBOX", 9, 4096, roots_ok)
        .await
        .expect("valid INTERNALDATE and literal body containing INTERNALDATE NIL must succeed");
    assert!(detail.body_text.contains("INTERNALDATE NIL"));
}

#[tokio::test]
async fn imap_rejects_non_utf8_metadata_without_panicking_and_allows_valid_utf8_metadata() {
    // 1. Greeting with non-UTF-8 `* METADATA` mailbox name must fail cleanly.
    let (port_greet, roots_greet) = spawn_tls_imap_server(|mut tls| async move {
        let _ = tls.write_all(b"* METADATA \"\xff\" \r\n").await;
        let _ = tls.shutdown().await;
    })
    .await;
    let err_greet = list_mailboxes_with_roots(&password_endpoint(port_greet), roots_greet)
        .await
        .expect_err("non-UTF-8 METADATA greeting must fail cleanly");
    assert!(
        err_greet.to_string().contains("METADATA"),
        "expected METADATA UTF-8 error, got: {err_greet}"
    );

    // 2. Mid-session non-UTF-8 `* METADATA` (quoted value, literal value, quoted entry name,
    //    and truncated multibyte UTF-8 at literal boundary) must fail cleanly without panicking.
    for raw in [
        &b"* METADATA \"INBOX\" (/shared/comment \"\xff\")\r\n{TAG} OK LIST\r\n"[..],
        &b"* METADATA \"INBOX\" (/shared/comment {1}\r\n\xff)\r\n{TAG} OK LIST\r\n"[..],
        &b"* METADATA \"INBOX\" (\"/shared/comment \xff\" NIL)\r\n{TAG} OK LIST\r\n"[..],
        &b"* METADATA \"INBOX\" (/shared/comment {1}\r\n\xc3\xa9)\r\n{TAG} OK LIST\r\n"[..],
    ] {
        let payload = raw.to_vec();
        let (port, roots) =
            spawn_tls_imap_server(move |tls| handle_list_raw_reply_client(tls, payload.clone()))
                .await;
        let err = list_mailboxes_with_roots(&password_endpoint(port), roots)
            .await
            .expect_err("non-UTF-8 METADATA reply must fail cleanly");
        assert!(
            err.to_string().contains("METADATA"),
            "expected METADATA UTF-8 error, got: {err}"
        );
    }

    // 3. Valid UTF-8 `* METADATA` (quoted + literal) alongside LIST succeeds.
    let valid_reply = b"* METADATA \"INBOX\" (/shared/comment \"B\xc3\xbcro\")\r\n\
        * METADATA \"INBOX\" (/shared/comment {5}\r\nB\xc3\xbcro)\r\n\
        * LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n\
        {TAG} OK LIST\r\n"
        .to_vec();
    let (port_ok, roots_ok) =
        spawn_tls_imap_server(move |tls| handle_list_raw_reply_client(tls, valid_reply.clone()))
            .await;
    let mailboxes = list_mailboxes_with_roots(&password_endpoint(port_ok), roots_ok)
        .await
        .expect("valid UTF-8 METADATA frames must succeed");
    assert_eq!(mailboxes.len(), 1);
    assert_eq!(mailboxes[0].name, "INBOX");
}

#[tokio::test]
async fn imap_rejects_deeply_nested_bodystructure_parens_without_stack_overflow() {
    // 1. Greeting with deeply nested BODYSTRUCTURE parentheses fails cleanly without stack overflow.
    let deep_greeting = format!("* 1 FETCH (BODYSTRUCTURE {}\r\n", "(".repeat(16_384));
    let (port_greet, roots_greet) = spawn_tls_imap_server(move |mut tls| {
        let payload = deep_greeting.clone();
        async move {
            let _ = tls.write_all(payload.as_bytes()).await;
            let _ = tls.shutdown().await;
        }
    })
    .await;
    let err_greet = list_mailboxes_with_roots(&password_endpoint(port_greet), roots_greet)
        .await
        .expect_err("deeply nested BODYSTRUCTURE greeting must fail cleanly");
    assert!(
        err_greet.to_string().contains("parenthesis nesting depth"),
        "expected paren-depth error, got: {err_greet}"
    );

    // 2. Mid-session unsolicited BODYSTRUCTURE nesting (direct + quote-desync bypass) fails cleanly.
    for reply in [
        format!(
            "* 1 FETCH (BODYSTRUCTURE {}\r\n{{TAG}} OK LIST\r\n",
            "(".repeat(256)
        ),
        format!(
            "* 1 FETCH (FOO (\"x) BODYSTRUCTURE {}\r\n{{TAG}} OK LIST\r\n",
            "(".repeat(256)
        ),
        format!(
            "* 1 FETCH (FOO (\"x) BAR \"y\" BODYSTRUCTURE {}\r\n{{TAG}} OK LIST\r\n",
            "(".repeat(256)
        ),
    ] {
        let payload = reply.into_bytes();
        let (port, roots) =
            spawn_tls_imap_server(move |tls| handle_list_raw_reply_client(tls, payload.clone()))
                .await;
        let err = list_mailboxes_with_roots(&password_endpoint(port), roots)
            .await
            .expect_err("deeply nested unsolicited BODYSTRUCTURE must fail cleanly");
        assert!(
            err.to_string().contains("parenthesis nesting depth"),
            "expected paren-depth error, got: {err}"
        );
    }

    // 3. Valid quoted mailbox name containing 100 `(` chars still succeeds.
    let quoted_name = "(".repeat(100);
    let ok_reply =
        format!("* LIST (\\HasNoChildren) \"/\" \"{quoted_name}\"\r\n{{TAG}} OK LIST\r\n")
            .into_bytes();
    let (port_ok, roots_ok) =
        spawn_tls_imap_server(move |tls| handle_list_raw_reply_client(tls, ok_reply.clone())).await;
    let mailboxes = list_mailboxes_with_roots(&password_endpoint(port_ok), roots_ok)
        .await
        .expect("quoted mailbox name with many parens must succeed");
    assert_eq!(mailboxes.len(), 1);
    assert_eq!(mailboxes[0].name, quoted_name);
}
