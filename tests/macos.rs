//! Offline cross-platform integration tests for macOS native backends:
//! - Read-only Apple Mail.app `Envelope Index` (SQLite) + `.emlx` reader & symlink defenses
//! - `EventKit` Calendar / Event / Reminder and `Contacts.framework` normalization & bounds
//! - Config defaults and MCP policy rejection of read-only `ek:` IDs on non-EventKit accounts

use std::io::Cursor;
use std::path::Path;

use chrono::{DateTime, Utc};
use rusqlite::Connection;
use serde_json::{Value, json};

use folio_mcp::accounts::AccountManager;
use folio_mcp::config::{
    AppConfig, DiscoveryConfig, HARD_MAX_RESULTS, ManualAccountConfig, SafetyConfig, WritesConfig,
};
#[cfg(unix)]
use folio_mcp::macos::emlx::{locate_emlx_file, read_emlx_mime};
use folio_mcp::macos::mail_app::MailAppStore;
use folio_mcp::macos::normalize::{
    MAX_MACOS_TASKS, RawMacCalendar, RawMacContact, RawMacEvent, RawMacReminder,
    RawMacReminderList, find_mac_contact_exact, normalize_calendars, normalize_contacts_search,
    normalize_events, normalize_reminder_lists, normalize_reminders, resolve_ek_target_id,
};
use folio_mcp::mail::mime::MailSearchQuery;
use folio_mcp::mcp::serve_io;

fn utc(rfc3339: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(rfc3339)
        .expect("valid rfc3339")
        .to_utc()
}

fn create_mail_app_fixture(root: &Path) {
    let mail_data = root.join("MailData");
    std::fs::create_dir_all(&mail_data).expect("mkdir MailData");
    let db_path = mail_data.join("Envelope Index");
    let conn = Connection::open(&db_path).expect("open sqlite");
    conn.execute_batch(
        "CREATE TABLE mailboxes (ROWID INTEGER PRIMARY KEY, url TEXT);
         CREATE TABLE subjects (ROWID INTEGER PRIMARY KEY, subject TEXT);
         CREATE TABLE addresses (ROWID INTEGER PRIMARY KEY, address TEXT, comment TEXT);
         CREATE TABLE summaries (ROWID INTEGER PRIMARY KEY, summary TEXT);
         CREATE TABLE recipients (ROWID INTEGER PRIMARY KEY, message INTEGER, address INTEGER, type INTEGER, position INTEGER);
         CREATE TABLE messages (
             ROWID INTEGER PRIMARY KEY,
             mailbox INTEGER,
             subject INTEGER,
             sender INTEGER,
             summary INTEGER,
             date_received INTEGER,
             read INTEGER,
             flagged INTEGER,
             deleted INTEGER,
             conversation_id INTEGER
         );

         INSERT INTO mailboxes (ROWID, url) VALUES
             (1, 'imap://UUID-1/INBOX'),
             (2, 'imap://UUID-1/%5BGmail%5D/Sent%20Mail');
         INSERT INTO subjects (ROWID, subject) VALUES
             (1, 'Q4 100% Budget Review'),
             (2, 'Re: Q4 100% Budget Review'),
             (3, 'Deleted Draft');
         INSERT INTO addresses (ROWID, address, comment) VALUES
             (1, 'alice@example.com', 'Alice Smith'),
             (2, 'bob@example.com', 'Bob Jones'),
             (3, 'carol@example.com', 'Carol Lee');
         INSERT INTO summaries (ROWID, summary) VALUES
             (1, 'Please check the attached Q4 spreadsheet'),
             (2, 'Looks good, approved!');
         INSERT INTO messages (ROWID, mailbox, subject, sender, summary, date_received, read, flagged, deleted, conversation_id) VALUES
             (101, 1, 1, 1, 1, 1765195200, 0, 1, 0, 777),
             (102, 2, 2, 2, 2, 1765198800, 1, 0, 0, 777),
             (103, 1, 3, 1, NULL, 1765202400, 0, 0, 1, 888);
         INSERT INTO recipients (message, address, type, position) VALUES
             (101, 2, 0, 0),
             (101, 3, 1, 1),
             (102, 1, 0, 0);",
    )
    .expect("seed Envelope Index");

    // Write a real .emlx file for ROWID 101 with HTML script injection + XML plist trailer.
    let msg_dir = root.join("UUID-1/INBOX.mbox/Data/1/Messages");
    std::fs::create_dir_all(&msg_dir).expect("mkdir Messages");
    let mime = concat!(
        "From: Alice Smith <alice@example.com>\r\n",
        "To: Bob Jones <bob@example.com>\r\n",
        "Cc: Carol Lee <carol@example.com>\r\n",
        "Subject: Q4 100% Budget Review\r\n",
        "Message-ID: <msg-101@example.com>\r\n",
        "Date: Mon, 08 Dec 2025 12:00:00 +0000\r\n",
        "Content-Type: text/html; charset=utf-8\r\n",
        "\r\n",
        "<html><body><script>evil()</script><p>Final Q4 numbers attached.</p></body></html>\r\n"
    );
    let plist = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>flags</key><integer>0</integer></dict></plist>";
    let emlx = format!("{}\n{mime}{plist}", mime.len());
    std::fs::write(msg_dir.join("101.emlx"), emlx).expect("write 101.emlx");
}

#[tokio::test]
async fn mail_app_store_lists_mailboxes_searches_reads_emlx_and_reads_threads() {
    let dir = tempfile::tempdir().expect("tempdir");
    let v10 = dir.path().join("V10");
    create_mail_app_fixture(&v10);
    let store = MailAppStore::from_root(v10).expect("store");

    let mailboxes = store.list_mailboxes().await.expect("mailboxes");
    let names: Vec<&str> = mailboxes.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, vec!["[Gmail]/Sent Mail", "INBOX"]);

    // Search with unread_only + LIKE literal '%' escaping + deleted row exclusion.
    let unread = store
        .search_messages(
            &MailSearchQuery {
                mailbox: Some("INBOX".into()),
                query: Some("100%".into()),
                from: Some("alice".into()),
                subject: None,
                since: Some("2025-12-01".into()),
                unread_only: true,
            },
            10,
        )
        .await
        .expect("search");
    assert_eq!(unread.len(), 1);
    assert_eq!(unread[0].uid, 101);
    assert_eq!(unread[0].thread_id.as_deref(), Some("777"));
    assert_eq!(unread[0].flags, vec!["\\Flagged"]);
    assert_eq!(unread[0].to, vec!["Bob Jones <bob@example.com>"]);

    // read_message hydrates 101.emlx and strips <script> and trailing plist.
    let detail = store
        .read_message("INBOX", 101, 4096)
        .await
        .expect("read_message 101");
    assert!(detail.body_text.contains("Final Q4 numbers attached."));
    assert!(!detail.body_text.contains("evil()"));
    assert!(!detail.body_text.contains("<plist"));
    assert_eq!(detail.cc, vec!["Carol Lee <carol@example.com>"]);

    // read_message for 102 (no .emlx on disk) falls back cleanly to SQLite summary snippet.
    let fallback = store
        .read_message("[Gmail]/Sent Mail", 102, 4096)
        .await
        .expect("read_message 102");
    assert_eq!(fallback.body_text, "Looks good, approved!");

    // Deleted message 103 is never returned.
    assert!(store.read_message("INBOX", 103, 4096).await.is_err());

    // read_thread returns both non-deleted messages in chronological order across mailboxes.
    let thread = store.read_thread("777", 10, 4096).await.expect("thread");
    assert_eq!(thread.len(), 2);
    assert_eq!(thread[0].summary.uid, 101);
    assert_eq!(thread[1].summary.uid, 102);

    // Invalid since date and non-numeric thread_id fail cleanly.
    assert!(
        store
            .search_messages(
                &MailSearchQuery {
                    since: Some("not-a-date".into()),
                    ..MailSearchQuery::default()
                },
                10,
            )
            .await
            .is_err()
    );
    assert!(store.read_thread("abc", 10, 4096).await.is_err());
}

#[tokio::test]
async fn mail_app_store_supports_legacy_subjects_comment_schema() {
    let dir = tempfile::tempdir().expect("tempdir");
    let v9 = dir.path().join("V9");
    std::fs::create_dir_all(v9.join("MailData")).expect("mkdir");
    let conn = Connection::open(v9.join("MailData/Envelope Index")).expect("open");
    conn.execute_batch(
        "CREATE TABLE mailboxes (ROWID INTEGER PRIMARY KEY, url TEXT);
         CREATE TABLE subjects (ROWID INTEGER PRIMARY KEY, comment TEXT);
         CREATE TABLE addresses (ROWID INTEGER PRIMARY KEY, address TEXT, comment TEXT);
         CREATE TABLE messages (ROWID INTEGER PRIMARY KEY, mailbox INTEGER, subject INTEGER, sender INTEGER, date_received INTEGER);
         INSERT INTO mailboxes VALUES (1, 'local://UUID/Archive');
         INSERT INTO subjects VALUES (1, 'Legacy Schema Subject');
         INSERT INTO addresses VALUES (1, 'dev@example.com', 'Dev');
         INSERT INTO messages VALUES (5, 1, 1, 1, 1765195200);",
    )
    .expect("seed legacy");

    let store = MailAppStore::from_root(v9).expect("store");
    let msgs = store
        .search_messages(&MailSearchQuery::default(), 10)
        .await
        .expect("search");
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].subject, "Legacy Schema Subject");
    assert_eq!(msgs[0].mailbox, "Archive");
}

#[tokio::test]
async fn mail_app_store_handles_real_timestamps_clamps_limits_and_hydrates_partial_emlx() {
    let dir = tempfile::tempdir().expect("tempdir");
    let v10 = dir.path().join("V10");
    std::fs::create_dir_all(v10.join("MailData")).expect("mkdir");
    let conn = Connection::open(v10.join("MailData/Envelope Index")).expect("open");
    conn.execute_batch(
        "CREATE TABLE mailboxes (ROWID INTEGER PRIMARY KEY, url TEXT);
         CREATE TABLE subjects (ROWID INTEGER PRIMARY KEY, subject TEXT);
         CREATE TABLE addresses (ROWID INTEGER PRIMARY KEY, address TEXT, comment TEXT);
         CREATE TABLE messages (
             ROWID INTEGER PRIMARY KEY,
             mailbox INTEGER,
             subject INTEGER,
             sender INTEGER,
             date_received REAL,
             read INTEGER,
             flagged INTEGER,
             deleted INTEGER,
             conversation_id INTEGER
         );
         INSERT INTO mailboxes VALUES (1, 'imap://UUID-1/INBOX');
         INSERT INTO subjects VALUES (1, 'Float Timestamp Subject');
         INSERT INTO addresses VALUES (1, 'sender@example.com', 'Sender');",
    )
    .expect("schema");

    // Seed more rows than HARD_MAX_RESULTS with REAL timestamps in the same thread.
    let total = HARD_MAX_RESULTS + 15;
    for i in 1..=total {
        #[allow(clippy::cast_precision_loss)]
        let ts = 1_765_195_200.5 + (i as f64);
        conn.execute(
            "INSERT INTO messages VALUES (?1, 1, 1, 1, ?2, 0, 0, 0, 9001)",
            rusqlite::params![i64::try_from(i).unwrap(), ts],
        )
        .expect("insert msg");
    }

    let msg_dir = v10.join("UUID-1/INBOX.mbox/Messages");
    std::fs::create_dir_all(&msg_dir).expect("mkdir Messages");
    let mime1 = "From: Sender <sender@example.com>\r\nSubject: Float Timestamp Subject\r\n\r\nBody one.\r\n";
    let mime2 = "From: Sender <sender@example.com>\r\nSubject: Float Timestamp Subject\r\n\r\nPartial body two.\r\n";
    std::fs::write(msg_dir.join("1.emlx"), format!("{}\n{mime1}", mime1.len())).expect("1.emlx");
    std::fs::write(
        msg_dir.join("2.partial.emlx"),
        format!("{}\n{mime2}", mime2.len()),
    )
    .expect("2.partial.emlx");

    let store = MailAppStore::from_root(v10).expect("store");
    let searched = store
        .search_messages(&MailSearchQuery::default(), 500)
        .await
        .expect("search with REAL timestamps");
    assert_eq!(searched.len(), HARD_MAX_RESULTS);
    assert!(searched[0].date.is_some());

    let detail = store
        .read_message("INBOX", 1, 4096)
        .await
        .expect("read_message REAL");
    assert!(detail.body_text.contains("Body one."));

    let thread = store
        .read_thread("9001", 500, 4096)
        .await
        .expect("read_thread REAL");
    assert_eq!(thread.len(), HARD_MAX_RESULTS);
    assert!(thread[0].body_text.contains("Body one."));
    assert!(thread[1].body_text.contains("Partial body two."));
}

#[test]
fn normalize_reminders_does_not_starve_open_tasks_behind_completed_items() {
    let mut raw: Vec<RawMacReminder> = (0..MAX_MACOS_TASKS + 5)
        .map(|i| RawMacReminder {
            identifier: format!("done-{i}"),
            list_id: "rem-1".into(),
            title: format!("Completed {i}"),
            notes: None,
            completed: true,
            due: None,
            completion_epoch_secs: None,
        })
        .collect();
    raw.push(RawMacReminder {
        identifier: "open-1".into(),
        list_id: "rem-1".into(),
        title: "Still Open".into(),
        notes: None,
        completed: false,
        due: Some("2026-12-10".into()),
        completion_epoch_secs: None,
    });

    let open = normalize_reminders(raw, false, 10, 512);
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].id, "open-1");
}

#[cfg(unix)]
#[test]
fn emlx_reader_and_locator_block_symlink_escape() {
    use std::os::unix::fs::symlink;

    let outer = tempfile::tempdir().expect("outer");
    let secret = outer.path().join("secret.txt");
    std::fs::write(&secret, "10\nTOP_SECRET").expect("write secret");

    let mail_root = outer.path().join("V10");
    let msg_dir = mail_root.join("Acc/INBOX.mbox/Messages");
    std::fs::create_dir_all(&msg_dir).expect("mkdir");
    let evil_link = msg_dir.join("42.emlx");
    symlink(&secret, &evil_link).expect("symlink");

    assert!(locate_emlx_file(&mail_root, 42).is_none());
    assert!(read_emlx_mime(&evil_link, &mail_root).is_err());
}

#[test]
fn eventkit_calendar_and_event_normalizers_sanitize_filter_and_sort() {
    let cals = normalize_calendars(vec![
        RawMacCalendar {
            identifier: "cal-work".into(),
            title: "Work\u{202E}\nCal".into(),
            source_title: Some("iCloud".into()),
            calendar_type: Some("caldav".into()),
        },
        RawMacCalendar {
            identifier: "cal-work".into(),
            title: "Duplicate".into(),
            source_title: None,
            calendar_type: None,
        },
    ]);
    assert_eq!(cals.len(), 1);
    assert_eq!(cals[0].id, "ek:cal-work");
    assert_eq!(cals[0].name, "Work Cal");
    assert_eq!(
        cals[0].description.as_deref(),
        Some("EventKit (iCloud, caldav)")
    );

    let avail = vec!["cal-work".to_string()];
    assert_eq!(
        resolve_ek_target_id(&avail, Some("EK:cal-work")).unwrap(),
        Some("cal-work")
    );
    assert!(resolve_ek_target_id(&avail, Some("ek:other")).is_err());

    let win_start = utc("2026-12-08T00:00:00Z");
    let win_end = utc("2026-12-10T00:00:00Z");
    let events = normalize_events(
        vec![
            RawMacEvent {
                uid: "ev-2".into(),
                calendar_id: "cal-work".into(),
                summary: "Later Meeting".into(),
                start_epoch_secs: Some(utc("2026-12-09T15:00:00Z").timestamp()),
                end_epoch_secs: Some(utc("2026-12-09T16:00:00Z").timestamp()),
                all_day: false,
                location: None,
                notes: None,
                organizer: Some("Alice <alice@example.com>".into()),
                attendees: vec!["Bob <bob@example.com>".into()],
                status: Some("CONFIRMED".into()),
                is_recurring: true,
                occurrence_epoch_secs: Some(utc("2026-12-09T15:00:00Z").timestamp()),
            },
            RawMacEvent {
                uid: "ev-1".into(),
                calendar_id: "cal-work".into(),
                summary: "All Day".into(),
                start_epoch_secs: Some(utc("2026-12-08T00:00:00Z").timestamp()),
                end_epoch_secs: Some(utc("2026-12-09T00:00:00Z").timestamp()),
                all_day: true,
                location: None,
                notes: None,
                organizer: None,
                attendees: Vec::new(),
                status: None,
                is_recurring: false,
                occurrence_epoch_secs: None,
            },
            RawMacEvent {
                uid: "ev-outside".into(),
                calendar_id: "cal-work".into(),
                summary: "Out of Window".into(),
                start_epoch_secs: Some(utc("2026-12-20T10:00:00Z").timestamp()),
                end_epoch_secs: Some(utc("2026-12-20T11:00:00Z").timestamp()),
                all_day: false,
                location: None,
                notes: None,
                organizer: None,
                attendees: Vec::new(),
                status: None,
                is_recurring: false,
                occurrence_epoch_secs: None,
            },
        ],
        win_start,
        win_end,
        10,
        1024,
    );
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].uid, "ev-1");
    assert_eq!(events[0].start.as_deref(), Some("2026-12-08"));
    assert_eq!(events[1].uid, "ev-2");
    assert_eq!(
        events[1].recurrence_id.as_deref(),
        Some("2026-12-09T15:00:00+00:00")
    );
}

#[test]
fn eventkit_reminders_and_contacts_normalizers_filter_and_match() {
    let lists = normalize_reminder_lists(vec![RawMacReminderList {
        identifier: "rem-1".into(),
        title: "Errands".into(),
    }]);
    assert_eq!(lists[0].id, "ek:rem-1");

    let tasks = normalize_reminders(
        vec![
            RawMacReminder {
                identifier: "t-done".into(),
                list_id: "rem-1".into(),
                title: "Completed item".into(),
                notes: None,
                completed: true,
                due: Some("2026-12-08".into()),
                completion_epoch_secs: Some(utc("2026-12-08T08:00:00Z").timestamp()),
            },
            RawMacReminder {
                identifier: "t-open".into(),
                list_id: "rem-1".into(),
                title: "Buy milk".into(),
                notes: Some("2%".into()),
                completed: false,
                due: Some("2026-12-09".into()),
                completion_epoch_secs: None,
            },
        ],
        false,
        10,
        512,
    );
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].id, "t-open");
    assert_eq!(tasks[0].status.as_deref(), Some("needsAction"));

    let raw_contacts = vec![
        RawMacContact {
            identifier: "cn-1".into(),
            given_name: "Ada".into(),
            middle_name: String::new(),
            family_name: "Lovelace".into(),
            nickname: String::new(),
            organization: "Engine Labs".into(),
            job_title: "Mathematician".into(),
            emails: vec!["ada@analytical.org".into()],
            phones: vec!["+44-20-7946-0958".into()],
            note: Some("First programmer".into()),
        },
        RawMacContact {
            identifier: "cn-2".into(),
            given_name: String::new(),
            middle_name: String::new(),
            family_name: String::new(),
            nickname: String::new(),
            organization: "Acme Corp".into(),
            job_title: String::new(),
            emails: vec!["support@acme.example".into()],
            phones: Vec::new(),
            note: None,
        },
    ];
    let found = normalize_contacts_search(raw_contacts.clone(), Some("acme"), 10, 512);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].full_name, "Acme Corp");

    let exact = find_mac_contact_exact(raw_contacts, "ADA@ANALYTICAL.ORG", 512).expect("ada");
    assert_eq!(exact.id, "cn-1");
}

#[tokio::test]
async fn config_defaults_and_mcp_reject_ek_ids_on_manual_accounts_and_writes() {
    let default_cfg: AppConfig = toml::from_str("").expect("default config");
    assert!(default_cfg.discovery.macos_native);
    assert!(!default_cfg.discovery.macos_mail_app);

    let custom_cfg: AppConfig =
        toml::from_str("[discovery]\nmacos_native = false\nmacos_mail_app = true\n")
            .expect("custom config");
    assert!(!custom_cfg.discovery.macos_native);
    assert!(custom_cfg.discovery.macos_mail_app);

    let manager = AccountManager::new(AppConfig {
        safety: SafetyConfig::default(),
        writes: WritesConfig {
            calendar: true,
            tasks: true,
            ..WritesConfig::default()
        },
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
        accounts: vec![ManualAccountConfig {
            id: "fastmail".into(),
            name: "Fastmail".into(),
            email: Some("alex@fastmail.com".into()),
            imap_host: None,
            imap_port: 993,
            imap_username: None,
            smtp_host: None,
            smtp_port: 465,
            smtp_username: None,
            caldav_url: Some("https://caldav.fastmail.com/dav/".into()),
            caldav_username: None,
            carddav_url: None,
            carddav_username: None,
        }],
    });

    let reqs = [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_events","arguments":{"account":"fastmail","calendar_id":"ek:cal-1","start":"2026-12-08","end":"2026-12-10"}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_tasks","arguments":{"account":"fastmail","list_id":"EK:rem-1"}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"create_event","arguments":{"account":"fastmail","calendar_id":"EK:cal-1","summary":"Sync","start":"2026-12-09T10:00:00Z"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"create_task","arguments":{"account":"fastmail","list_id":"ek:rem-1","title":"Test"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"complete_task","arguments":{"account":"fastmail","list_id":"EK:rem-1","task_id":"t1"}}}),
    ];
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

    let replies: Vec<Value> = String::from_utf8(out)
        .expect("utf8")
        .lines()
        .map(|l| serde_json::from_str(l).expect("json"))
        .collect();
    assert_eq!(replies.len(), 5);
    for (idx, reply) in replies.iter().enumerate() {
        assert_eq!(
            reply["result"]["isError"], true,
            "expected error for reply {idx}: {reply}"
        );
        let text = reply["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            text.contains("ek:"),
            "reply {idx} missing ek: detail: {text}"
        );
    }
}

/// Real macOS runtime integration tests exercising live `objc2-event-kit`, `objc2-contacts`,
/// non-blocking TCC probes, `AccountManager::doctor()`, and native APFS/Darwin Mail.app paths.
/// Runs natively on `macos-latest` in GitHub Actions CI.
#[cfg(target_os = "macos")]
mod macos_native_runtime_tests {
    use std::time::{Duration, Instant};

    use folio_mcp::accounts::AccountManager;
    use folio_mcp::config::{AppConfig, DiscoveryConfig, HttpConfig, SafetyConfig, WritesConfig};
    use folio_mcp::error::FolioError;
    use folio_mcp::macos::{contacts, eventkit, native_account_summary, probe_native_status};

    #[tokio::test]
    async fn macos_tcc_probes_are_non_blocking_and_doctor_reports_native_checks() {
        let started = Instant::now();
        let status = probe_native_status();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "TCC status probes must be non-blocking (elapsed: {:?})",
            started.elapsed()
        );
        assert_ne!(status.calendar.doctor_label(), "");
        assert_ne!(status.reminders.doctor_label(), "");
        assert_ne!(status.contacts.doctor_label(), "");

        let manager = AccountManager::new(AppConfig {
            safety: SafetyConfig::default(),
            writes: WritesConfig::default(),
            discovery: DiscoveryConfig {
                macos_native: true,
                macos_mail_app: true,
                ..DiscoveryConfig::default()
            },
            http: HttpConfig::default(),
            accounts: Vec::new(),
        });
        let report = manager.doctor().await;
        assert_eq!(report.os, "macos");
        for expected in [
            "macOS Calendar (EventKit)",
            "macOS Reminders (EventKit)",
            "macOS Contacts (Contacts.framework)",
            "macOS Mail.app (Envelope Index)",
        ] {
            assert!(
                report.checks.iter().any(|(name, _)| name == expected),
                "missing doctor check '{expected}' in {:?}",
                report.checks
            );
        }

        let accounts = manager.list_accounts().await.expect("list_accounts");
        let has_native = accounts.iter().any(|a| a.id == "macos_native");
        assert_eq!(has_native, native_account_summary(&status).is_some());
    }

    #[tokio::test]
    async fn macos_eventkit_and_contacts_validate_args_and_fail_cleanly_without_tcc() {
        // Argument validation must fail cleanly with InvalidArgument before touching TCC.
        let bad_window =
            eventkit::list_events(None, Some("2026-12-10"), Some("2026-12-08"), 10, 1024)
                .await
                .expect_err("inverted window must fail");
        assert!(matches!(bad_window, FolioError::InvalidArgument(_)));

        let empty_contact = contacts::get_contact("   ", 1024)
            .await
            .expect_err("empty contact_id must fail");
        assert!(matches!(empty_contact, FolioError::InvalidArgument(_)));

        // Live EventKit / Contacts calls on headless macOS runners must complete quickly
        // without hanging on a GUI TCC dialog (returning Ok if authorized or clean Backend error).
        let status = probe_native_status();
        let cal_res = eventkit::list_calendars().await;
        if !status.calendar.is_readable() {
            assert!(
                matches!(cal_res, Err(FolioError::Backend(_))),
                "expected clean Backend error when Calendar TCC not granted, got: {cal_res:?}"
            );
        }

        let rem_res = eventkit::list_task_lists().await;
        if !status.reminders.is_readable() {
            assert!(
                matches!(rem_res, Err(FolioError::Backend(_))),
                "expected clean Backend error when Reminders TCC not granted, got: {rem_res:?}"
            );
        }

        let contacts_res = contacts::search_contacts(None, 10, 512).await;
        if !status.contacts.is_readable() {
            assert!(
                matches!(contacts_res, Err(FolioError::Backend(_))),
                "expected clean Backend error when Contacts TCC not granted, got: {contacts_res:?}"
            );
        }
    }
}
