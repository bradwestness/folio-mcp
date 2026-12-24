//! Cross-platform offline tests + live Windows COM `IDispatch` integration tests for
//! the Windows Classic Outlook COM backend (`src/windows/`).

use std::io::Cursor;

use chrono::{DateTime, NaiveDate, Utc};
use serde_json::{Value, json};

use folio_mcp::accounts::AccountManager;
use folio_mcp::config::{
    AppConfig, DiscoveryConfig, HARD_MAX_RESULTS, HttpConfig, ManualAccountConfig, SafetyConfig,
    WritesConfig,
};
use folio_mcp::mail::mime::MailSearchQuery;
use folio_mcp::mcp::serve_io;
use folio_mcp::windows::normalize_calendar::{
    RawOlkCalendar, RawOlkEvent, normalize_calendars, normalize_events, resolve_olk_target_id,
};
use folio_mcp::windows::normalize_contacts_tasks::{
    RawOlkContact, RawOlkTask, RawOlkTaskList, find_olk_contact_exact, normalize_contacts_search,
    normalize_task_lists, normalize_tasks,
};
use folio_mcp::windows::normalize_mail::{
    EntryIdCache, RawOlkAttachment, RawOlkFolder, RawOlkMessage, conversation_id_matches,
    normalize_mailboxes, normalize_message_detail, normalize_messages_search,
    normalize_thread_messages,
};
use folio_mcp::windows::{
    FolderWalkChild, FolderWalkLimits, FolderWalkRoot, MAX_OUTLOOK_FOLDERS_VISITED,
    MAX_OUTLOOK_TASKS, entry_id_to_uid, walk_outlook_folders_bfs,
};

fn utc(rfc3339: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(rfc3339)
        .expect("valid rfc3339")
        .to_utc()
}

fn sample_raw_messages() -> Vec<RawOlkMessage> {
    vec![
        RawOlkMessage {
            entry_id: "entry-101".into(),
            mailbox: "Inbox".into(),
            subject: "Q4 Budget Review".into(),
            sender_name: "Alice Smith".into(),
            sender_email: "alice@example.com".into(),
            to: vec!["bob@example.com".into()],
            cc: vec!["carol@example.com".into(), "CAROL@EXAMPLE.COM".into()],
            received_utc: Some(utc("2026-12-08T12:00:00Z")),
            unread: true,
            flagged: true,
            conversation_id: Some("CONV-777".into()),
            categories: vec!["Finance".into(), "Urgent".into()],
            body_text: None,
            html_body: Some(
                "<html><body><script>evil()</script><p>Final Q4 numbers attached.</p></body></html>"
                    .into(),
            ),
            attachments: vec![RawOlkAttachment {
                filename: Some("budget.xlsx".into()),
                size_bytes: 12_345,
            }],
        },
        RawOlkMessage {
            entry_id: "entry-102".into(),
            mailbox: "Inbox".into(),
            subject: "Re: Q4 Budget Review".into(),
            sender_name: "Bob Jones".into(),
            sender_email: "bob@example.com".into(),
            to: vec!["alice@example.com".into()],
            cc: Vec::new(),
            received_utc: Some(utc("2026-12-08T13:00:00Z")),
            unread: false,
            flagged: false,
            conversation_id: Some("conv-777".into()),
            categories: Vec::new(),
            body_text: Some("Approved, looks great!".into()),
            html_body: None,
            attachments: Vec::new(),
        },
    ]
}

#[test]
fn outlook_mail_normalizers_filter_sanitize_and_sort() {
    let folders = normalize_mailboxes(vec![
        RawOlkFolder {
            entry_id: "f-2".into(),
            path: "Sent Items".into(),
        },
        RawOlkFolder {
            entry_id: "f-1".into(),
            path: "Inbox\u{202E}\n".into(),
        },
        RawOlkFolder {
            entry_id: "f-dup".into(),
            path: "inbox".into(),
        },
    ]);
    let names: Vec<&str> = folders.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, vec!["Inbox", "Sent Items"]);

    let raw_msgs = sample_raw_messages();
    let unread = normalize_messages_search(
        raw_msgs.clone(),
        &MailSearchQuery {
            mailbox: Some("Inbox".into()),
            query: Some("budget".into()),
            from: Some("alice".into()),
            subject: None,
            since: Some("2026-12-01".into()),
            unread_only: true,
        },
        10,
    )
    .expect("search");
    assert_eq!(unread.len(), 1);
    assert_eq!(unread[0].uid, entry_id_to_uid("entry-101"));
    assert_eq!(unread[0].flags, vec!["\\Flagged"]);
    assert_eq!(unread[0].labels, vec!["Finance", "Urgent"]);
    assert_eq!(unread[0].thread_id.as_deref(), Some("CONV-777"));

    assert!(
        normalize_messages_search(
            raw_msgs.clone(),
            &MailSearchQuery {
                since: Some("not-a-date".into()),
                ..MailSearchQuery::default()
            },
            10,
        )
        .is_err()
    );

    let detail = normalize_message_detail(&raw_msgs[0], 4096);
    assert!(detail.body_text.contains("Final Q4 numbers attached."));
    assert!(!detail.body_text.contains("evil()"));
    assert_eq!(detail.cc, vec!["carol@example.com"]);
    assert_eq!(detail.attachments.len(), 1);
    assert_eq!(
        detail.attachments[0].filename.as_deref(),
        Some("budget.xlsx")
    );

    let thread = normalize_thread_messages(raw_msgs, "CONV-777", 10, 4096);
    assert_eq!(thread.len(), 2);
    assert_eq!(thread[0].summary.uid, entry_id_to_uid("entry-101"));
    assert_eq!(thread[1].summary.uid, entry_id_to_uid("entry-102"));

    assert!(conversation_id_matches(Some("  conv-777 "), "CONV-777"));
    assert!(!conversation_id_matches(Some("CONV-OTHER"), "CONV-777"));
    assert!(!conversation_id_matches(None, "CONV-777"));
    assert!(!conversation_id_matches(Some("CONV-777"), "   "));
}

#[test]
fn outlook_entry_id_cache_evicts_fifo() {
    let cache = EntryIdCache::new();
    cache.insert_with_cap("Inbox", 1, "e1".into(), 2);
    cache.insert_with_cap("Inbox", 2, "e2".into(), 2);
    cache.insert_with_cap("Inbox", 3, "e3".into(), 2);
    assert_eq!(cache.get("inbox", 1), None);
    assert_eq!(cache.get("INBOX", 2).as_deref(), Some("e2"));
    assert_eq!(cache.get("Inbox", 3).as_deref(), Some("e3"));
}

#[test]
fn outlook_calendar_and_event_normalizers() {
    let cals = normalize_calendars(vec![
        RawOlkCalendar {
            entry_id: "cal-work".into(),
            name: "Work\u{202E}\nCalendar".into(),
            store_name: Some("alex@corp.com".into()),
        },
        RawOlkCalendar {
            entry_id: "cal-work".into(),
            name: "Duplicate".into(),
            store_name: None,
        },
    ]);
    assert_eq!(cals.len(), 1);
    assert_eq!(cals[0].id, "olk:cal-work");
    assert_eq!(cals[0].name, "Work Calendar");
    assert_eq!(
        cals[0].description.as_deref(),
        Some("Outlook COM (alex@corp.com)")
    );

    let avail = vec!["cal-work".to_string()];
    assert_eq!(
        resolve_olk_target_id(&avail, Some("OLK:cal-work")).unwrap(),
        Some("cal-work")
    );
    assert!(resolve_olk_target_id(&avail, Some("olk:unknown")).is_err());
    assert!(resolve_olk_target_id(&avail, Some("ek:cal-work")).is_err());

    let events = normalize_events(
        vec![
            RawOlkEvent {
                entry_id: "ev-2".into(),
                global_id: Some("GLOBAL-SYNC".into()),
                calendar_id: "cal-work".into(),
                subject: "Weekly Sync".into(),
                start_utc: Some(utc("2026-12-09T15:00:00Z")),
                end_utc: Some(utc("2026-12-09T16:00:00Z")),
                all_day: false,
                location: Some("Teams".into()),
                body: Some("Agenda items".into()),
                organizer: Some("Alice".into()),
                attendees: vec!["Bob".into(), "bob".into()],
                is_recurring: true,
                meeting_status: Some(5),
            },
            RawOlkEvent {
                entry_id: "ev-1".into(),
                global_id: None,
                calendar_id: "cal-work".into(),
                subject: "Company Holiday".into(),
                start_utc: Some(utc("2026-12-08T00:00:00Z")),
                end_utc: Some(utc("2026-12-09T00:00:00Z")),
                all_day: true,
                location: None,
                body: None,
                organizer: None,
                attendees: Vec::new(),
                is_recurring: false,
                meeting_status: Some(1),
            },
            RawOlkEvent {
                entry_id: "ev-out".into(),
                global_id: None,
                calendar_id: "cal-work".into(),
                subject: "Next Month".into(),
                start_utc: Some(utc("2027-01-15T10:00:00Z")),
                end_utc: Some(utc("2027-01-15T11:00:00Z")),
                all_day: false,
                location: None,
                body: None,
                organizer: None,
                attendees: Vec::new(),
                is_recurring: false,
                meeting_status: None,
            },
        ],
        utc("2026-12-08T00:00:00Z"),
        utc("2026-12-10T00:00:00Z"),
        10,
        1024,
    );
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].uid, "ev-1");
    assert_eq!(events[0].start.as_deref(), Some("2026-12-08"));
    assert_eq!(events[1].uid, "GLOBAL-SYNC");
    assert_eq!(events[1].status.as_deref(), Some("CANCELLED"));
    assert_eq!(events[1].attendees, vec!["Bob"]);
    assert_eq!(
        events[1].recurrence_id.as_deref(),
        Some("2026-12-09T15:00:00+00:00")
    );
}

#[test]
fn outlook_contacts_and_tasks_normalizers() {
    let contacts = vec![
        RawOlkContact {
            entry_id: "ct-1".into(),
            full_name: "Grace Hopper".into(),
            first_name: "Grace".into(),
            last_name: "Hopper".into(),
            company: "US Navy".into(),
            job_title: "Rear Admiral".into(),
            emails: vec!["grace@navy.mil".into()],
            phones: vec!["+1-555-0100".into()],
            body: Some("COBOL pioneer".into()),
        },
        RawOlkContact {
            entry_id: "ct-2".into(),
            full_name: String::new(),
            first_name: String::new(),
            last_name: String::new(),
            company: "Contoso".into(),
            job_title: String::new(),
            emails: vec!["info@contoso.example".into()],
            phones: Vec::new(),
            body: None,
        },
    ];
    let found = normalize_contacts_search(contacts.clone(), Some("contoso"), 10, 512);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].full_name, "Contoso");
    let exact = find_olk_contact_exact(contacts, "GRACE@NAVY.MIL", 512).expect("grace");
    assert_eq!(exact.id, "ct-1");

    let lists = normalize_task_lists(vec![RawOlkTaskList {
        entry_id: "tl-1".into(),
        name: "Tasks".into(),
    }]);
    assert_eq!(lists[0].id, "olk:tl-1");

    let mut raw_tasks: Vec<RawOlkTask> = (0..MAX_OUTLOOK_TASKS + 5)
        .map(|i| RawOlkTask {
            entry_id: format!("done-{i}"),
            list_id: "tl-1".into(),
            subject: format!("Done {i}"),
            body: None,
            complete: true,
            status_code: Some(2),
            due_date: None,
            completed_utc: None,
        })
        .collect();
    raw_tasks.push(RawOlkTask {
        entry_id: "open-1".into(),
        list_id: "tl-1".into(),
        subject: "Ship Windows COM tests".into(),
        body: Some("Verify on windows-latest".into()),
        complete: false,
        status_code: Some(1),
        due_date: NaiveDate::from_ymd_opt(2026, 12, 12),
        completed_utc: None,
    });
    let open = normalize_tasks(raw_tasks, false, HARD_MAX_RESULTS + 50, 512);
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].id, "open-1");
    assert_eq!(open[0].status.as_deref(), Some("IN-PROCESS"));
    assert_eq!(open[0].due.as_deref(), Some("2026-12-12"));
}

#[tokio::test]
async fn config_defaults_and_mcp_reject_olk_ids_on_manual_accounts_and_writes() {
    let default_cfg: AppConfig = toml::from_str("").expect("default config");
    assert!(!default_cfg.discovery.windows_outlook);

    let custom_cfg: AppConfig =
        toml::from_str("[discovery]\nwindows_outlook = true\n").expect("custom config");
    assert!(custom_cfg.discovery.windows_outlook);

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
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_events","arguments":{"account":"fastmail","calendar_id":"olk:cal-1","start":"2026-12-08","end":"2026-12-10"}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_tasks","arguments":{"account":"fastmail","list_id":"OLK:tl-1"}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"create_event","arguments":{"account":"fastmail","calendar_id":"OLK:cal-1","summary":"Sync","start":"2026-12-09T10:00:00Z"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"delete_event","arguments":{"account":"fastmail","calendar_id":"olk:cal-1","uid":"ev-1"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"create_task","arguments":{"account":"fastmail","list_id":"olk:tl-1","title":"Test"}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"complete_task","arguments":{"account":"fastmail","list_id":"OLK:tl-1","task_id":"t1"}}}),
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
    assert_eq!(replies.len(), 6);
    for (idx, reply) in replies.iter().enumerate() {
        assert_eq!(
            reply["result"]["isError"], true,
            "expected error for reply {idx}: {reply}"
        );
        let text = reply["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            text.contains("olk:"),
            "reply {idx} missing olk: detail: {text}"
        );
    }
}

#[tokio::test]
async fn mcp_read_thread_accepts_outlook_conversation_id_past_arg_validation() {
    let manager = AccountManager::new(AppConfig {
        safety: SafetyConfig::default(),
        writes: WritesConfig::default(),
        discovery: DiscoveryConfig {
            gnome_online_accounts: false,
            evolution_data_server: false,
            macos_native: false,
            macos_mail_app: false,
            windows_outlook: false,
            allow_accounts: Vec::new(),
            deny_accounts: Vec::new(),
        },
        http: HttpConfig::default(),
        accounts: Vec::new(),
    });

    let reqs = [
        // 32-char hex Outlook ConversationID must pass MCP argument validation and reach account dispatch.
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_thread","arguments":{"account":"windows_outlook","thread_id":"5B8E9A1234C567890ABCDEF123456789"}}}),
        // Control characters and oversized thread_ids must still be rejected at argument validation.
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_thread","arguments":{"account":"windows_outlook","thread_id":"5B8E\r\n9A12"}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_thread","arguments":{"account":"windows_outlook","thread_id":"A".repeat(129)}}}),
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
    assert_eq!(replies.len(), 3);

    let msg0 = replies[0]["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        msg0.contains("not found") && !msg0.contains("invalid argument"),
        "expected Outlook hex ConversationID to pass arg validation and reach account lookup, got: {msg0}"
    );
    for (idx, reply) in replies.iter().enumerate().skip(1) {
        let text = reply["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            text.contains("invalid argument"),
            "expected reply {idx} to fail argument validation, got: {text}"
        );
    }
}

#[test]
fn outlook_folder_bfs_bounds_deep_mail_trees_and_finds_shallow_calendars() {
    // Store root has Inbox with 100 subfolders each containing 100 subfolders (10,100 mail folders)
    // alongside top-level Calendar (with a Team Calendar child). Searching for calendars (type 1)
    // must stay strictly within MAX_OUTLOOK_FOLDERS_VISITED and still discover both calendars.
    let mut probes = 0usize;
    let roots = vec![FolderWalkRoot {
        entry_id: Some("STORE-ROOT".into()),
        store_name: Some("alex@contoso.com".into()),
        handle: "ROOT".to_string(),
    }];

    let found = walk_outlook_folders_bfs(
        roots,
        1,
        FolderWalkLimits::default(),
        |parent, cap, visit| {
            let children: Vec<FolderWalkChild<String>> = match parent.as_str() {
                "ROOT" => vec![
                    FolderWalkChild {
                        entry_id: "F-INBOX".into(),
                        name: "Inbox".into(),
                        default_item_type: Some(0),
                        handle: "INBOX".into(),
                    },
                    FolderWalkChild {
                        entry_id: "F-CAL".into(),
                        name: "Calendar".into(),
                        default_item_type: Some(1),
                        handle: "CAL".into(),
                    },
                ],
                "CAL" => vec![FolderWalkChild {
                    entry_id: "F-CAL-TEAM".into(),
                    name: "Team Calendar".into(),
                    default_item_type: Some(1),
                    handle: "CAL-TEAM".into(),
                }],
                "INBOX" => (0..100)
                    .map(|i| FolderWalkChild {
                        entry_id: format!("F-L1-{i}"),
                        name: format!("Project-{i}"),
                        default_item_type: Some(0),
                        handle: format!("L1-{i}"),
                    })
                    .collect(),
                other if other.starts_with("L1-") => (0..100)
                    .map(|j| FolderWalkChild {
                        entry_id: format!("F-{other}-{j}"),
                        name: format!("Sub-{j}"),
                        default_item_type: Some(0),
                        handle: format!("L2-{other}-{j}"),
                    })
                    .collect(),
                _ => Vec::new(),
            };

            for child in children.into_iter().take(cap) {
                probes += 1;
                if !visit(Some(child)) {
                    break;
                }
            }
        },
    );

    assert!(
        probes <= MAX_OUTLOOK_FOLDERS_VISITED,
        "folder traversal exceeded visited budget: {probes} > {MAX_OUTLOOK_FOLDERS_VISITED}"
    );
    let ids: Vec<&str> = found.iter().map(|f| f.entry_id.as_str()).collect();
    assert_eq!(ids, vec!["F-CAL", "F-CAL-TEAM"]);
    assert_eq!(found[0].path, "Calendar");
    assert_eq!(found[1].path, "Calendar/Team Calendar");
    assert_eq!(found[0].store_name.as_deref(), Some("alex@contoso.com"));
}

#[test]
fn outlook_folder_bfs_breaks_cycles_and_dedups_entry_ids() {
    // Cycle graph (STORE-ROOT -> A -> B -> A, B -> B, B -> STORE-ROOT) plus duplicate store root.
    let mut cycle_probes = 0usize;
    let roots = vec![
        FolderWalkRoot {
            entry_id: Some("STORE-ROOT".into()),
            store_name: Some("Primary".into()),
            handle: "ROOT".to_string(),
        },
        FolderWalkRoot {
            entry_id: Some("STORE-ROOT".into()),
            store_name: Some("DuplicateStore".into()),
            handle: "ROOT".to_string(),
        },
    ];

    let found = walk_outlook_folders_bfs(
        roots,
        0,
        FolderWalkLimits::default(),
        |parent, cap, visit| {
            let children: Vec<FolderWalkChild<String>> = match parent.as_str() {
                "ROOT" => vec![FolderWalkChild {
                    entry_id: "ID-A".into(),
                    name: "FolderA".into(),
                    default_item_type: Some(0),
                    handle: "A".into(),
                }],
                "A" => vec![FolderWalkChild {
                    entry_id: "ID-B".into(),
                    name: "FolderB".into(),
                    default_item_type: Some(0),
                    handle: "B".into(),
                }],
                "B" => vec![
                    FolderWalkChild {
                        entry_id: "ID-A".into(),
                        name: "BackToA".into(),
                        default_item_type: Some(0),
                        handle: "A".into(),
                    },
                    FolderWalkChild {
                        entry_id: "ID-B".into(),
                        name: "SelfLoop".into(),
                        default_item_type: Some(0),
                        handle: "B".into(),
                    },
                    FolderWalkChild {
                        entry_id: "STORE-ROOT".into(),
                        name: "BackToRoot".into(),
                        default_item_type: Some(0),
                        handle: "ROOT".into(),
                    },
                ],
                _ => Vec::new(),
            };
            for child in children.into_iter().take(cap) {
                cycle_probes += 1;
                if !visit(Some(child)) {
                    break;
                }
            }
        },
    );

    let ids: Vec<&str> = found.iter().map(|f| f.entry_id.as_str()).collect();
    assert_eq!(ids, vec!["ID-A", "ID-B"]);
    assert_eq!(cycle_probes, 5);
}

#[test]
fn outlook_folder_bfs_caps_empty_entry_id_cycles_and_failed_probes() {
    fn visit_virtual_cycle(
        _parent: &String,
        cap: usize,
        visit: &mut dyn FnMut(Option<FolderWalkChild<String>>) -> bool,
    ) {
        for i in 0..cap {
            let item = if i % 2 == 0 {
                Some(FolderWalkChild {
                    entry_id: String::new(),
                    name: "SearchFolder".into(),
                    default_item_type: Some(0),
                    handle: format!("virtual-{i}"),
                })
            } else {
                None
            };
            if !visit(item) {
                break;
            }
        }
    }

    let limits = FolderWalkLimits {
        max_results: 256,
        max_visited: 25,
        max_depth: 6,
        max_subfolders_per_node: 128,
    };
    let virtual_found = walk_outlook_folders_bfs(
        vec![FolderWalkRoot {
            entry_id: None,
            store_name: None,
            handle: "root".to_string(),
        }],
        0,
        limits,
        visit_virtual_cycle,
    );
    assert_eq!(virtual_found.len(), 0);
}

/// Real Windows COM STA + in-process `#[implement(IDispatch)]` mock Outlook integration tests.
/// Runs natively on `windows-latest` in CI, exercising real `CoInitializeEx`, `GetIDsOfNames`,
/// `Invoke`, `VARIANT` BSTR/DATE/BOOL/I4/DISPATCH marshalling, `DISPATCH_PROPERTYPUT`, and
/// `folio_mcp::windows::outlook_query` end-to-end.
#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
mod windows_com_runtime_tests {
    use std::collections::HashMap;
    use std::mem::ManuallyDrop;
    use std::sync::{Arc, Mutex};

    use chrono::{DateTime, Utc};
    use windows::Win32::Foundation::{DISP_E_UNKNOWNNAME, E_NOTIMPL};
    use windows::Win32::System::Com::{
        DISPATCH_FLAGS, DISPATCH_PROPERTYPUT, DISPPARAMS, EXCEPINFO, IDispatch, IDispatch_Impl,
        ITypeInfo,
    };
    use windows::Win32::System::Variant::{
        VARIANT, VARIANT_0, VARIANT_0_0, VARIANT_0_0_0, VT_DATE,
    };
    use windows::core::{Error, GUID, PCWSTR, Result as WinResult, implement};

    use folio_mcp::accounts::AccountManager;
    use folio_mcp::config::{AppConfig, DiscoveryConfig, HttpConfig, SafetyConfig, WritesConfig};
    use folio_mcp::mail::mime::MailSearchQuery;
    use folio_mcp::windows::dispatch::{
        ComStaGuard, DispObject, run_on_sta_thread, variant_to_bool, variant_to_i32,
        variant_to_string,
    };
    use folio_mcp::windows::outlook_query::{
        get_contact_with_app, list_calendars_with_app, list_events_with_app,
        list_mailboxes_with_app, list_task_lists_with_app, list_tasks_with_app,
        read_message_with_app, read_thread_with_app, search_contacts_with_app,
        search_messages_with_app,
    };
    use folio_mcp::windows::{
        MAX_OUTLOOK_FOLDERS_VISITED, entry_id_to_uid, probe_outlook_status, utc_to_ole_date,
    };

    fn utc(rfc3339: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(rfc3339)
            .expect("valid rfc3339")
            .to_utc()
    }

    fn vt_date(dt: DateTime<Utc>) -> VARIANT {
        VARIANT {
            Anonymous: VARIANT_0 {
                Anonymous: ManuallyDrop::new(VARIANT_0_0 {
                    vt: VT_DATE,
                    wReserved1: 0,
                    wReserved2: 0,
                    wReserved3: 0,
                    Anonymous: VARIANT_0_0_0 {
                        date: utc_to_ole_date(dt),
                    },
                }),
            },
        }
    }

    type MockNode = Arc<Mutex<MockState>>;

    #[derive(Clone)]
    enum MockVal {
        Str(String),
        I32(i32),
        Bool(bool),
        Date(DateTime<Utc>),
        Disp(MockNode),
    }

    impl MockVal {
        fn to_variant(&self) -> VARIANT {
            match self {
                Self::Str(s) => VARIANT::from(s.as_str()),
                Self::I32(n) => VARIANT::from(*n),
                Self::Bool(b) => VARIANT::from(*b),
                Self::Date(dt) => vt_date(*dt),
                Self::Disp(node) => VARIANT::from(MockDisp::to_dispatch(node)),
            }
        }
    }

    #[derive(Default)]
    struct MockState {
        props: HashMap<String, MockVal>,
        items: Vec<MockNode>,
        by_id: HashMap<String, MockNode>,
        default_folders: HashMap<i32, MockNode>,
        include_recurrences_set: bool,
        sort_before_recurrences: bool,
        fail_restrict: bool,
        restricted_count_override: Option<i32>,
        item_calls: usize,
        restrict_filters: Vec<String>,
        sort_calls: Vec<String>,
        prop_reads: Vec<String>,
    }

    #[implement(IDispatch)]
    struct MockDisp {
        state: MockNode,
    }

    impl MockDisp {
        fn to_dispatch(node: &MockNode) -> IDispatch {
            Self {
                state: Arc::clone(node),
            }
            .into()
        }

        fn new_shared(state: MockState) -> (MockNode, MockNode) {
            let shared = Arc::new(Mutex::new(state));
            (Arc::clone(&shared), shared)
        }

        fn from_props_shared(props: Vec<(&str, MockVal)>) -> (MockNode, MockNode) {
            let mut map = HashMap::new();
            for (k, v) in props {
                map.insert(k.to_ascii_lowercase(), v);
            }
            Self::new_shared(MockState {
                props: map,
                ..MockState::default()
            })
        }

        fn from_props(props: Vec<(&str, MockVal)>) -> MockNode {
            Self::from_props_shared(props).0
        }

        fn collection(items: Vec<MockNode>) -> (MockNode, MockNode) {
            let mut props = HashMap::new();
            props.insert(
                "count".to_string(),
                MockVal::I32(i32::try_from(items.len()).unwrap_or(0)),
            );
            Self::new_shared(MockState {
                props,
                items,
                ..MockState::default()
            })
        }
    }

    const MEMBER_NAMES: &[&str] = &[
        "getnamespace",
        "folders",
        "count",
        "item",
        "name",
        "entryid",
        "defaultitemtype",
        "getdefaultfolder",
        "getitemfromid",
        "items",
        "sort",
        "restrict",
        "includerecurrences",
        "class",
        "subject",
        "sendername",
        "senderemailaddress",
        "to",
        "cc",
        "receivedtime",
        "unread",
        "flagicon",
        "ismarkedastask",
        "conversationid",
        "categories",
        "body",
        "htmlbody",
        "attachments",
        "filename",
        "displayname",
        "size",
        "globalappointmentid",
        "startutc",
        "endutc",
        "start",
        "end",
        "alldayevent",
        "location",
        "organizer",
        "requiredattendees",
        "optionalattendees",
        "isrecurring",
        "meetingstatus",
        "fullname",
        "firstname",
        "lastname",
        "companyname",
        "jobtitle",
        "email1address",
        "email2address",
        "email3address",
        "businesstelephonenumber",
        "mobiletelephonenumber",
        "hometelephonenumber",
        "primarytelephonenumber",
        "complete",
        "status",
        "duedate",
        "datecompleted",
    ];

    fn member_id(name: &str) -> Option<i32> {
        let lower = name.to_ascii_lowercase();
        MEMBER_NAMES
            .iter()
            .position(|&m| m == lower)
            .and_then(|idx| i32::try_from(idx + 1).ok())
    }

    fn member_name(id: i32) -> Option<&'static str> {
        usize::try_from(id.checked_sub(1)?)
            .ok()
            .and_then(|idx| MEMBER_NAMES.get(idx).copied())
    }

    fn dispatch_member(
        guard: &mut MockState,
        member: &str,
        args: &[VARIANT],
    ) -> WinResult<VARIANT> {
        match member {
            "getnamespace" => {
                let ns_name = args.first().and_then(variant_to_string).unwrap_or_default();
                if !ns_name.eq_ignore_ascii_case("MAPI") {
                    return Err(Error::from(DISP_E_UNKNOWNNAME));
                }
                guard
                    .props
                    .get("namespace")
                    .map(MockVal::to_variant)
                    .ok_or_else(|| Error::from(DISP_E_UNKNOWNNAME))
            }
            "getdefaultfolder" => {
                let id = args.first().and_then(variant_to_i32).unwrap_or(-1);
                guard
                    .default_folders
                    .get(&id)
                    .map(MockDisp::to_dispatch)
                    .map(VARIANT::from)
                    .ok_or_else(|| Error::from(DISP_E_UNKNOWNNAME))
            }
            "getitemfromid" => {
                let entry_id = args.first().and_then(variant_to_string).unwrap_or_default();
                guard
                    .by_id
                    .get(&entry_id)
                    .map(MockDisp::to_dispatch)
                    .map(VARIANT::from)
                    .ok_or_else(|| Error::from(DISP_E_UNKNOWNNAME))
            }
            "item" => {
                guard.item_calls += 1;
                let idx_1based = args.first().and_then(variant_to_i32).unwrap_or(0);
                let idx =
                    usize::try_from(idx_1based - 1).map_err(|_| Error::from(DISP_E_UNKNOWNNAME))?;
                guard
                    .items
                    .get(idx)
                    .map(MockDisp::to_dispatch)
                    .map(VARIANT::from)
                    .ok_or_else(|| Error::from(DISP_E_UNKNOWNNAME))
            }
            "sort" => {
                if let Some(col) = args.first().and_then(variant_to_string) {
                    guard.sort_calls.push(col);
                }
                Ok(VARIANT::default())
            }
            "restrict" => {
                if let Some(filter) = args.first().and_then(variant_to_string) {
                    guard.restrict_filters.push(filter);
                }
                if guard.fail_restrict {
                    return Err(Error::from(DISP_E_UNKNOWNNAME));
                }
                let (copy, copy_state) = MockDisp::collection(guard.items.clone());
                if let Some(count_override) = guard.restricted_count_override {
                    copy_state
                        .lock()
                        .expect("mock lock")
                        .props
                        .insert("count".to_string(), MockVal::I32(count_override));
                }
                Ok(VARIANT::from(MockDisp::to_dispatch(&copy)))
            }
            _ => {
                guard.prop_reads.push(member.to_string());
                Ok(guard
                    .props
                    .get(member)
                    .map(MockVal::to_variant)
                    .unwrap_or_default())
            }
        }
    }

    impl IDispatch_Impl for MockDisp_Impl {
        fn GetTypeInfoCount(&self) -> WinResult<u32> {
            Ok(0)
        }

        fn GetTypeInfo(&self, _itinfo: u32, _lcid: u32) -> WinResult<ITypeInfo> {
            Err(Error::from(E_NOTIMPL))
        }

        fn GetIDsOfNames(
            &self,
            _riid: *const GUID,
            rgsznames: *const PCWSTR,
            cnames: u32,
            _lcid: u32,
            rgdispid: *mut i32,
        ) -> WinResult<()> {
            if cnames == 0 || rgsznames.is_null() || rgdispid.is_null() {
                return Err(Error::from(DISP_E_UNKNOWNNAME));
            }
            let name =
                unsafe { (*rgsznames).to_string() }.map_err(|_| Error::from(DISP_E_UNKNOWNNAME))?;
            let Some(id) = member_id(&name) else {
                return Err(Error::from(DISP_E_UNKNOWNNAME));
            };
            unsafe {
                *rgdispid = id;
            }
            Ok(())
        }

        fn Invoke(
            &self,
            dispidmember: i32,
            _riid: *const GUID,
            _lcid: u32,
            wflags: DISPATCH_FLAGS,
            pdispparams: *const DISPPARAMS,
            pvarresult: *mut VARIANT,
            _pexcepinfo: *mut EXCEPINFO,
            _puargerr: *mut u32,
        ) -> WinResult<()> {
            let Some(member) = member_name(dispidmember) else {
                return Err(Error::from(DISP_E_UNKNOWNNAME));
            };
            let args: Vec<VARIANT> = unsafe {
                if pdispparams.is_null() {
                    Vec::new()
                } else {
                    let params = &*pdispparams;
                    if params.cArgs == 0 || params.rgvarg.is_null() {
                        Vec::new()
                    } else {
                        std::slice::from_raw_parts(params.rgvarg, params.cArgs as usize)
                            .iter()
                            .rev()
                            .cloned()
                            .collect()
                    }
                }
            };

            let mut guard = self.state.lock().expect("mock lock");
            if (wflags.0 & DISPATCH_PROPERTYPUT.0) != 0 {
                if member == "includerecurrences"
                    && let Some(val) = args.first().and_then(variant_to_bool)
                {
                    guard.include_recurrences_set = val;
                    if val {
                        guard.sort_before_recurrences = !guard.sort_calls.is_empty();
                    }
                }
                return Ok(());
            }

            let out = dispatch_member(&mut guard, member, &args)?;
            if !pvarresult.is_null() {
                unsafe {
                    std::ptr::write(pvarresult, out);
                }
            }
            Ok(())
        }
    }

    fn build_mock_mail_folder(empty_folders: &MockNode) -> (MockNode, MockNode, MockNode) {
        let att = MockDisp::from_props(vec![
            ("FileName", MockVal::Str("report.pdf".into())),
            ("Size", MockVal::I32(4096)),
        ]);
        let (atts_coll, _) = MockDisp::collection(vec![att]);

        let mail1 = MockDisp::from_props(vec![
            ("Class", MockVal::I32(43)),
            ("EntryID", MockVal::Str("OLK-MAIL-1".into())),
            ("Subject", MockVal::Str("Windows COM Readiness".into())),
            ("SenderName", MockVal::Str("Alice Smith".into())),
            (
                "SenderEmailAddress",
                MockVal::Str("alice@contoso.com".into()),
            ),
            ("To", MockVal::Str("bob@contoso.com".into())),
            ("CC", MockVal::Str("carol@contoso.com".into())),
            ("ReceivedTime", MockVal::Date(utc("2026-12-08T14:00:00Z"))),
            ("UnRead", MockVal::Bool(true)),
            ("FlagIcon", MockVal::I32(6)),
            ("ConversationID", MockVal::Str("CONV-WIN-1".into())),
            ("Categories", MockVal::Str("Work, Engineering".into())),
            (
                "HTMLBody",
                MockVal::Str(
                    "<html><script>pwn()</script><p>COM IDispatch works cleanly!</p></html>".into(),
                ),
            ),
            ("Attachments", MockVal::Disp(atts_coll)),
        ]);
        let mail2 = MockDisp::from_props(vec![
            ("Class", MockVal::I32(43)),
            ("EntryID", MockVal::Str("OLK-MAIL-2".into())),
            ("Subject", MockVal::Str("Re: Windows COM Readiness".into())),
            ("SenderName", MockVal::Str("Bob Jones".into())),
            ("SenderEmailAddress", MockVal::Str("bob@contoso.com".into())),
            ("To", MockVal::Str("alice@contoso.com".into())),
            ("ReceivedTime", MockVal::Date(utc("2026-12-08T15:00:00Z"))),
            ("UnRead", MockVal::Bool(false)),
            ("FlagIcon", MockVal::I32(0)),
            ("ConversationID", MockVal::Str("CONV-WIN-1".into())),
            ("Body", MockVal::Str("Verified on windows-latest!".into())),
        ]);
        let (inbox_items, _) = MockDisp::collection(vec![mail1.clone(), mail2.clone()]);
        let folder = MockDisp::from_props(vec![
            ("Name", MockVal::Str("Inbox".into())),
            ("EntryID", MockVal::Str("FOLDER-INBOX".into())),
            ("DefaultItemType", MockVal::I32(0)),
            ("Items", MockVal::Disp(inbox_items)),
            ("Folders", MockVal::Disp(empty_folders.clone())),
        ]);
        (folder, mail1, mail2)
    }

    fn build_mock_calendar_folder(empty_folders: &MockNode) -> (MockNode, MockNode) {
        let ev1 = MockDisp::from_props(vec![
            ("Class", MockVal::I32(26)),
            ("EntryID", MockVal::Str("OLK-EV-1".into())),
            ("GlobalAppointmentID", MockVal::Str("GLOBAL-EV-1".into())),
            ("Subject", MockVal::Str("Release Review".into())),
            ("StartUTC", MockVal::Date(utc("2026-12-09T16:00:00Z"))),
            ("EndUTC", MockVal::Date(utc("2026-12-09T17:00:00Z"))),
            ("AllDayEvent", MockVal::Bool(false)),
            ("Location", MockVal::Str("Room 42".into())),
            ("Body", MockVal::Str("Check 3-OS CI".into())),
            ("Organizer", MockVal::Str("Alice Smith".into())),
            ("RequiredAttendees", MockVal::Str("bob@contoso.com".into())),
            ("IsRecurring", MockVal::Bool(true)),
            ("MeetingStatus", MockVal::I32(1)),
        ]);
        let ev2 = MockDisp::from_props(vec![
            ("Class", MockVal::I32(26)),
            ("EntryID", MockVal::Str("OLK-EV-2".into())),
            ("Subject", MockVal::Str("All-Day Offsite".into())),
            ("StartUTC", MockVal::Date(utc("2026-12-08T00:00:00Z"))),
            ("EndUTC", MockVal::Date(utc("2026-12-09T00:00:00Z"))),
            ("AllDayEvent", MockVal::Bool(true)),
            ("IsRecurring", MockVal::Bool(false)),
            ("MeetingStatus", MockVal::I32(1)),
        ]);
        let (cal_items, cal_items_state) = MockDisp::collection(vec![ev1, ev2]);
        let folder = MockDisp::from_props(vec![
            ("Name", MockVal::Str("Calendar".into())),
            ("EntryID", MockVal::Str("FOLDER-CAL".into())),
            ("DefaultItemType", MockVal::I32(1)),
            ("Items", MockVal::Disp(cal_items)),
            ("Folders", MockVal::Disp(empty_folders.clone())),
        ]);
        (folder, cal_items_state)
    }

    fn build_mock_contacts_and_tasks(empty_folders: &MockNode) -> (MockNode, MockNode) {
        let contact = MockDisp::from_props(vec![
            ("Class", MockVal::I32(40)),
            ("EntryID", MockVal::Str("OLK-CT-1".into())),
            ("FullName", MockVal::Str("Ada Lovelace".into())),
            ("CompanyName", MockVal::Str("Analytical Engines".into())),
            ("JobTitle", MockVal::Str("Chief Mathematician".into())),
            ("Email1Address", MockVal::Str("ada@engines.example".into())),
            (
                "MobileTelephoneNumber",
                MockVal::Str("+44-20-7946-0958".into()),
            ),
            ("Body", MockVal::Str("First programmer".into())),
        ]);
        let (contact_items, _) = MockDisp::collection(vec![contact]);
        let contacts_folder = MockDisp::from_props(vec![
            ("Name", MockVal::Str("Contacts".into())),
            ("EntryID", MockVal::Str("FOLDER-CONTACTS".into())),
            ("DefaultItemType", MockVal::I32(2)),
            ("Items", MockVal::Disp(contact_items)),
            ("Folders", MockVal::Disp(empty_folders.clone())),
        ]);

        let task_open = MockDisp::from_props(vec![
            ("Class", MockVal::I32(48)),
            ("EntryID", MockVal::Str("OLK-TASK-1".into())),
            ("Subject", MockVal::Str("Verify Windows COM".into())),
            ("Body", MockVal::Str("Run on windows-latest".into())),
            ("Complete", MockVal::Bool(false)),
            ("Status", MockVal::I32(1)),
            ("DueDate", MockVal::Date(utc("2026-12-10T00:00:00Z"))),
        ]);
        let task_done = MockDisp::from_props(vec![
            ("Class", MockVal::I32(48)),
            ("EntryID", MockVal::Str("OLK-TASK-2".into())),
            ("Subject", MockVal::Str("Completed item".into())),
            ("Complete", MockVal::Bool(true)),
            ("Status", MockVal::I32(2)),
            ("DateCompleted", MockVal::Date(utc("2026-12-08T09:00:00Z"))),
        ]);
        let (task_items, _) = MockDisp::collection(vec![task_open, task_done]);
        let tasks_folder = MockDisp::from_props(vec![
            ("Name", MockVal::Str("Tasks".into())),
            ("EntryID", MockVal::Str("FOLDER-TASKS".into())),
            ("DefaultItemType", MockVal::I32(3)),
            ("Items", MockVal::Disp(task_items)),
            ("Folders", MockVal::Disp(empty_folders.clone())),
        ]);
        (contacts_folder, tasks_folder)
    }

    fn build_mock_outlook_app() -> (DispObject, Arc<Mutex<MockState>>) {
        let (empty_folders, _) = MockDisp::collection(Vec::new());
        let (inbox_folder, mail1, mail2) = build_mock_mail_folder(&empty_folders);
        let (cal_folder, cal_items_state) = build_mock_calendar_folder(&empty_folders);
        let (contacts_folder, tasks_folder) = build_mock_contacts_and_tasks(&empty_folders);

        let (store_subfolders, _) = MockDisp::collection(vec![
            inbox_folder.clone(),
            cal_folder.clone(),
            contacts_folder.clone(),
            tasks_folder.clone(),
        ]);
        let store_root = MockDisp::from_props(vec![
            ("Name", MockVal::Str("alex@contoso.com".into())),
            ("EntryID", MockVal::Str("STORE-ROOT".into())),
            ("DefaultItemType", MockVal::I32(-1)),
            ("Folders", MockVal::Disp(store_subfolders)),
        ]);
        let (ns_folders, _) = MockDisp::collection(vec![store_root]);

        let mut ns_state = MockState::default();
        ns_state
            .props
            .insert("folders".into(), MockVal::Disp(ns_folders));
        ns_state.default_folders.insert(6, inbox_folder);
        ns_state.default_folders.insert(9, cal_folder);
        ns_state.default_folders.insert(10, contacts_folder);
        ns_state.default_folders.insert(13, tasks_folder);
        ns_state.by_id.insert("OLK-MAIL-1".into(), mail1);
        ns_state.by_id.insert("OLK-MAIL-2".into(), mail2);
        let (ns_disp, _) = MockDisp::new_shared(ns_state);

        let app_node = MockDisp::from_props(vec![("namespace", MockVal::Disp(ns_disp))]);
        (
            DispObject::new(MockDisp::to_dispatch(&app_node)),
            cal_items_state,
        )
    }

    #[test]
    fn windows_com_mock_outlook_mail_end_to_end() {
        let _sta = ComStaGuard::init().expect("COM STA init");
        let (app, _) = build_mock_outlook_app();

        let mailboxes = list_mailboxes_with_app(&app).expect("list_mailboxes");
        assert_eq!(mailboxes.len(), 1);
        assert_eq!(mailboxes[0].name, "Inbox");

        let unread = search_messages_with_app(
            &app,
            &MailSearchQuery {
                mailbox: Some("Inbox".into()),
                unread_only: true,
                ..MailSearchQuery::default()
            },
            10,
        )
        .expect("search_messages");
        assert_eq!(unread.len(), 1);
        assert_eq!(unread[0].subject, "Windows COM Readiness");
        assert_eq!(unread[0].labels, vec!["Work", "Engineering"]);

        let uid1 = entry_id_to_uid("OLK-MAIL-1");
        let detail1 = read_message_with_app(&app, "Inbox", uid1, 4096).expect("read cached");
        assert!(detail1.body_text.contains("COM IDispatch works cleanly!"));
        assert!(!detail1.body_text.contains("pwn()"));
        assert_eq!(detail1.attachments.len(), 1);
        assert_eq!(
            detail1.attachments[0].filename.as_deref(),
            Some("report.pdf")
        );

        let uid2 = entry_id_to_uid("OLK-MAIL-2");
        let detail2 = read_message_with_app(&app, "INBOX", uid2, 4096).expect("read uncached");
        assert!(detail2.body_text.contains("Verified on windows-latest!"));

        let thread = read_thread_with_app(&app, "Inbox", "CONV-WIN-1", 10, 4096).expect("thread");
        assert_eq!(thread.len(), 2);
        assert_eq!(thread[0].summary.uid, uid1);
        assert_eq!(thread[1].summary.uid, uid2);

        // Missing UID and unknown COM property return clean errors.
        assert!(read_message_with_app(&app, "Inbox", 999_999, 4096).is_err());
        assert!(app.get_prop("DoesNotExist").is_err());
    }

    struct MockThreadFixture {
        app: DispObject,
        inbox_items: Arc<Mutex<MockState>>,
        unrelated: Arc<Mutex<MockState>>,
        non_mail: Arc<Mutex<MockState>>,
        match1: Arc<Mutex<MockState>>,
        match2: Arc<Mutex<MockState>>,
    }

    fn build_mock_thread_fixture() -> MockThreadFixture {
        let (empty_folders, _) = MockDisp::collection(Vec::new());
        let att = MockDisp::from_props(vec![
            ("FileName", MockVal::Str("huge.bin".into())),
            ("Size", MockVal::I32(10_000_000)),
        ]);
        let (atts_coll, _) = MockDisp::collection(vec![att]);

        let (unrelated_mail, unrelated) = MockDisp::from_props_shared(vec![
            ("Class", MockVal::I32(43)),
            ("EntryID", MockVal::Str("OLK-UNRELATED".into())),
            ("Subject", MockVal::Str("Huge Newsletter".into())),
            ("ConversationID", MockVal::Str("CONV-OTHER".into())),
            ("Body", MockVal::Str("Should never be fetched".into())),
            (
                "HTMLBody",
                MockVal::Str("<html><body>Huge HTML</body></html>".into()),
            ),
            ("Attachments", MockVal::Disp(atts_coll)),
        ]);
        let (non_mail_item, non_mail) = MockDisp::from_props_shared(vec![
            ("Class", MockVal::I32(26)),
            ("EntryID", MockVal::Str("OLK-NON-MAIL".into())),
            ("ConversationID", MockVal::Str("CONV-TARGET".into())),
            ("Body", MockVal::Str("Appointment body".into())),
        ]);
        let (match1_item, match1) = MockDisp::from_props_shared(vec![
            ("Class", MockVal::I32(43)),
            ("EntryID", MockVal::Str("OLK-MATCH-1".into())),
            ("Subject", MockVal::Str("Thread Start".into())),
            ("ReceivedTime", MockVal::Date(utc("2026-12-08T10:00:00Z"))),
            ("ConversationID", MockVal::Str("CONV-TARGET".into())),
            ("Body", MockVal::Str("First message".into())),
        ]);
        let (match2_item, match2) = MockDisp::from_props_shared(vec![
            ("Class", MockVal::I32(43)),
            ("EntryID", MockVal::Str("OLK-MATCH-2".into())),
            ("Subject", MockVal::Str("Re: Thread Start".into())),
            ("ReceivedTime", MockVal::Date(utc("2026-12-08T11:00:00Z"))),
            ("ConversationID", MockVal::Str("conv-target".into())),
            ("Body", MockVal::Str("Second message".into())),
        ]);

        let (inbox_items_disp, inbox_items) = MockDisp::collection(vec![
            unrelated_mail,
            non_mail_item,
            match1_item,
            match2_item,
        ]);
        let inbox_folder = MockDisp::from_props(vec![
            ("Name", MockVal::Str("Inbox".into())),
            ("EntryID", MockVal::Str("FOLDER-INBOX".into())),
            ("DefaultItemType", MockVal::I32(0)),
            ("Items", MockVal::Disp(inbox_items_disp)),
            ("Folders", MockVal::Disp(empty_folders)),
        ]);

        let mut ns_state = MockState::default();
        ns_state.default_folders.insert(6, inbox_folder);
        let (ns_disp, _) = MockDisp::new_shared(ns_state);
        let app_node = MockDisp::from_props(vec![("namespace", MockVal::Disp(ns_disp))]);
        let app = DispObject::new(MockDisp::to_dispatch(&app_node));

        MockThreadFixture {
            app,
            inbox_items,
            unrelated,
            non_mail,
            match1,
            match2,
        }
    }

    #[test]
    fn windows_com_read_thread_filters_conversation_id_before_body_extraction() {
        let _sta = ComStaGuard::init().expect("COM STA init");
        let fx = build_mock_thread_fixture();

        // limit == 0 returns immediately without touching Inbox items.
        let empty =
            read_thread_with_app(&fx.app, "Inbox", "CONV-TARGET", 0, 4096).expect("limit 0");
        assert_eq!(empty.len(), 0);
        assert_eq!(fx.inbox_items.lock().expect("lock").item_calls, 0);

        // Full thread read extracts Body/HTMLBody/Attachments ONLY for matching mail items.
        let thread =
            read_thread_with_app(&fx.app, "Inbox", "  CONV-TARGET  ", 10, 4096).expect("thread");
        assert_eq!(thread.len(), 2);
        assert_eq!(thread[0].body_text, "First message");
        assert_eq!(thread[1].body_text, "Second message");

        let unrelated_reads = fx.unrelated.lock().expect("lock").prop_reads.clone();
        assert!(unrelated_reads.iter().any(|p| p == "conversationid"));
        for forbidden in ["body", "htmlbody", "attachments", "subject", "sendername"] {
            assert!(
                !unrelated_reads.iter().any(|p| p == forbidden),
                "unrelated message must not fetch '{forbidden}', saw: {unrelated_reads:?}"
            );
        }

        let non_mail_reads = fx.non_mail.lock().expect("lock").prop_reads.clone();
        assert_eq!(non_mail_reads.len(), 1);
        assert_eq!(non_mail_reads[0], "class");

        let match1_reads = fx.match1.lock().expect("lock").prop_reads.clone();
        assert!(match1_reads.iter().any(|p| p == "body"));

        // Capping at limit = 1 stops scanning after the first match (never extracts match2 body).
        fx.match1.lock().expect("lock").prop_reads.clear();
        fx.match2.lock().expect("lock").prop_reads.clear();
        let capped =
            read_thread_with_app(&fx.app, "Inbox", "CONV-TARGET", 1, 4096).expect("capped");
        assert_eq!(capped.len(), 1);
        assert_eq!(
            fx.match2.lock().expect("lock").prop_reads.len(),
            0,
            "scan must stop after reaching max_matches without touching later items"
        );
    }

    #[test]
    fn windows_com_mock_outlook_calendar_contacts_tasks_end_to_end() {
        let _sta = ComStaGuard::init().expect("COM STA init");
        let (app, cal_items_state) = build_mock_outlook_app();

        let calendars = list_calendars_with_app(&app).expect("list_calendars");
        assert_eq!(calendars.len(), 1);
        assert_eq!(calendars[0].id, "olk:FOLDER-CAL");
        assert_eq!(
            calendars[0].description.as_deref(),
            Some("Outlook COM (alex@contoso.com)")
        );

        let events = list_events_with_app(
            &app,
            Some("olk:FOLDER-CAL"),
            utc("2026-12-08T00:00:00Z"),
            utc("2026-12-10T00:00:00Z"),
            10,
            4096,
        )
        .expect("list_events");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].summary, "All-Day Offsite");
        assert!(events[0].all_day);
        assert_eq!(events[1].uid, "GLOBAL-EV-1");
        assert_eq!(
            events[1].recurrence_id.as_deref(),
            Some("2026-12-09T16:00:00+00:00")
        );
        {
            let cal_guard = cal_items_state.lock().expect("lock");
            assert!(cal_guard.include_recurrences_set);
            assert!(
                cal_guard.sort_before_recurrences,
                "Outlook requires Sort(\"[Start]\") before IncludeRecurrences = true"
            );
            assert_eq!(cal_guard.restrict_filters.len(), 1);
            assert!(cal_guard.restrict_filters[0].contains("[Start] <="));
        }

        let contacts =
            search_contacts_with_app(&app, Some("analytical"), 10, 512).expect("search_contacts");
        assert_eq!(contacts.len(), 1);
        assert_eq!(contacts[0].full_name, "Ada Lovelace");
        let by_email = get_contact_with_app(&app, "ADA@ENGINES.EXAMPLE", 512).expect("get_contact");
        assert_eq!(by_email.id, "OLK-CT-1");

        let lists = list_task_lists_with_app(&app).expect("list_task_lists");
        assert_eq!(lists.len(), 1);
        assert_eq!(lists[0].id, "olk:FOLDER-TASKS");

        let open_tasks =
            list_tasks_with_app(&app, Some("olk:FOLDER-TASKS"), false, 10, 512).expect("open");
        assert_eq!(open_tasks.len(), 1);
        assert_eq!(open_tasks[0].title, "Verify Windows COM");

        let all_tasks =
            list_tasks_with_app(&app, Some("olk:FOLDER-TASKS"), true, 10, 512).expect("all");
        assert_eq!(all_tasks.len(), 2);
    }

    #[test]
    fn windows_com_events_reject_restrict_failure_and_cap_i32_max_counts() {
        let _sta = ComStaGuard::init().expect("COM STA init");
        let (app, cal_items_state) = build_mock_outlook_app();

        // 1. When Restrict fails, list_events_with_app must propagate the error instead of
        // falling back to an unrestricted IncludeRecurrences = true collection.
        {
            let mut guard = cal_items_state.lock().expect("lock");
            guard.fail_restrict = true;
            guard.props.insert("count".into(), MockVal::I32(i32::MAX));
        }
        assert!(
            list_events_with_app(
                &app,
                Some("olk:FOLDER-CAL"),
                utc("2026-12-08T00:00:00Z"),
                utc("2026-12-10T00:00:00Z"),
                10,
                4096,
            )
            .is_err()
        );
        assert_eq!(
            cal_items_state.lock().expect("lock").item_calls,
            0,
            "failed Restrict must not scan the unrestricted recurring Items collection"
        );

        // 2. When Restrict succeeds but Outlook reports Count == i32::MAX (standard
        // IncludeRecurrences quirk), scanning must stay bounded and return the real events.
        {
            let mut guard = cal_items_state.lock().expect("lock");
            guard.fail_restrict = false;
            guard.restricted_count_override = Some(i32::MAX);
        }
        let events = list_events_with_app(
            &app,
            Some("olk:FOLDER-CAL"),
            utc("2026-12-08T00:00:00Z"),
            utc("2026-12-10T00:00:00Z"),
            10,
            4096,
        )
        .expect("bounded scan on i32::MAX restricted collection");
        assert_eq!(events.len(), 2);
    }

    #[tokio::test]
    async fn windows_sta_runner_and_doctor_handle_environment_cleanly() {
        let val = run_on_sta_thread("smoke", || Ok(42usize))
            .await
            .expect("STA runner");
        assert_eq!(val, 42);

        let status = probe_outlook_status();
        assert_ne!(status.doctor_label(), "");

        let manager = AccountManager::new(AppConfig {
            safety: SafetyConfig::default(),
            writes: WritesConfig::default(),
            discovery: DiscoveryConfig {
                windows_outlook: true,
                ..DiscoveryConfig::default()
            },
            http: HttpConfig::default(),
            accounts: Vec::new(),
        });
        let report = manager.doctor().await;
        assert_eq!(report.os, "windows");
        assert!(
            report
                .checks
                .iter()
                .any(|(name, _)| name.contains("Windows Credential Manager")),
            "checks: {:?}",
            report.checks
        );
        assert!(
            report
                .checks
                .iter()
                .any(|(name, _)| name.contains("Windows Classic Outlook")),
            "checks: {:?}",
            report.checks
        );
    }

    fn build_mock_wide_mail_parents(empty_folders: &MockNode) -> (Vec<MockNode>, Vec<MockNode>) {
        let mut child_states = Vec::new();
        let mut wide_parents = Vec::new();
        for p in 0..30 {
            let mut leaves = Vec::new();
            for l in 0..50 {
                leaves.push(MockDisp::from_props(vec![
                    ("Name", MockVal::Str(format!("Leaf-{p}-{l}"))),
                    ("EntryID", MockVal::Str(format!("MAIL-LEAF-{p}-{l}"))),
                    ("DefaultItemType", MockVal::I32(0)),
                    ("Folders", MockVal::Disp(empty_folders.clone())),
                ]));
            }
            let (leaf_coll, leaf_coll_state) = MockDisp::collection(leaves);
            child_states.push(leaf_coll_state);
            wide_parents.push(MockDisp::from_props(vec![
                ("Name", MockVal::Str(format!("Archive-{p}"))),
                ("EntryID", MockVal::Str(format!("MAIL-PARENT-{p}"))),
                ("DefaultItemType", MockVal::I32(0)),
                ("Folders", MockVal::Disp(leaf_coll)),
            ]));
        }
        (wide_parents, child_states)
    }

    #[test]
    fn windows_com_folder_discovery_bounds_deep_mail_trees_and_breaks_cycles() {
        let _sta = ComStaGuard::init().expect("COM STA init");
        let (empty_folders, _) = MockDisp::collection(Vec::new());

        let (cycle_a, first_cycle_state) = MockDisp::from_props_shared(vec![
            ("Name", MockVal::Str("CycleA".into())),
            ("EntryID", MockVal::Str("CYCLE-A".into())),
            ("DefaultItemType", MockVal::I32(0)),
        ]);
        let (cycle_b, second_cycle_state) = MockDisp::from_props_shared(vec![
            ("Name", MockVal::Str("CycleB".into())),
            ("EntryID", MockVal::Str("CYCLE-B".into())),
            ("DefaultItemType", MockVal::I32(0)),
        ]);
        let (first_children, first_children_state) = MockDisp::collection(vec![cycle_b]);
        let (second_children, second_children_state) = MockDisp::collection(vec![cycle_a.clone()]);
        first_cycle_state
            .lock()
            .expect("lock")
            .props
            .insert("folders".into(), MockVal::Disp(first_children));
        second_cycle_state
            .lock()
            .expect("lock")
            .props
            .insert("folders".into(), MockVal::Disp(second_children));

        let (wide_parents, child_states) = build_mock_wide_mail_parents(&empty_folders);
        let cal_folder = MockDisp::from_props(vec![
            ("Name", MockVal::Str("Calendar".into())),
            ("EntryID", MockVal::Str("FOLDER-CAL".into())),
            ("DefaultItemType", MockVal::I32(1)),
            ("Folders", MockVal::Disp(empty_folders)),
        ]);

        let mut top_level = vec![cycle_a];
        top_level.extend(wide_parents);
        top_level.push(cal_folder);
        let (store_subfolders, store_subfolders_state) = MockDisp::collection(top_level);
        let store_root = MockDisp::from_props(vec![
            ("Name", MockVal::Str("alex@contoso.com".into())),
            ("EntryID", MockVal::Str("STORE-ROOT".into())),
            ("DefaultItemType", MockVal::I32(-1)),
            ("Folders", MockVal::Disp(store_subfolders)),
        ]);
        let (ns_folders, _) = MockDisp::collection(vec![store_root]);
        let ns_disp = MockDisp::from_props(vec![("folders", MockVal::Disp(ns_folders))]);
        let app_node = MockDisp::from_props(vec![("namespace", MockVal::Disp(ns_disp))]);
        let app = DispObject::new(MockDisp::to_dispatch(&app_node));

        let calendars = list_calendars_with_app(&app).expect("list_calendars");
        assert_eq!(calendars.len(), 1);
        assert_eq!(calendars[0].id, "olk:FOLDER-CAL");

        let total_probes: usize = store_subfolders_state.lock().expect("lock").item_calls
            + first_children_state.lock().expect("lock").item_calls
            + second_children_state.lock().expect("lock").item_calls
            + child_states
                .iter()
                .map(|s| s.lock().expect("lock").item_calls)
                .sum::<usize>();
        assert!(
            total_probes <= MAX_OUTLOOK_FOLDERS_VISITED,
            "COM folder traversal exceeded MAX_OUTLOOK_FOLDERS_VISITED: {total_probes}"
        );

        let mailboxes = list_mailboxes_with_app(&app).expect("list_mailboxes");
        assert!(mailboxes.iter().any(|m| m.name == "CycleA"));
        assert!(mailboxes.iter().any(|m| m.name == "CycleA/CycleB"));
        assert!(!mailboxes.iter().any(|m| m.name.contains("CycleB/CycleA")));

        first_cycle_state.lock().expect("lock").props.clear();
        second_cycle_state.lock().expect("lock").props.clear();
    }
}
