//! Offline cross-platform integration tests for the Evolution Data Server (EDS)
//! local cache adapter: INI catalog resolution, S-expression safety, recurring VEVENT
//! override hydration, contact search/lookup, and MCP policy integration.

use std::io::Cursor;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use folio_mcp::accounts::AccountManager;
use folio_mcp::config::{
    AppConfig, DiscoveryConfig, ManualAccountConfig, SafetyConfig, WritesConfig,
};
use folio_mcp::eds::catalog::{MAX_EDS_ADDRESSBOOKS, MAX_EDS_CALENDARS, parse_eds_catalog};
use folio_mcp::eds::sexp::{
    MAX_RECURRING_UID_HYDRATION, build_contact_email_sexp, build_contact_search_sexp,
    build_time_range_sexp, build_uid_batch_sexp, escape_sexp_string, format_eds_calendar_id,
    parse_eds_calendar_id, pick_eds_bus_name, validate_eds_backend_target,
};
use folio_mcp::eds::{
    EDS_LOCAL_ACCOUNT_ID, MAX_COLLECTED_EDS_EVENTS, collect_eds_contacts_search,
    expand_eds_vevents, extract_recurring_uids, find_eds_contact_exact, local_account_summary,
    resolve_eds_event_window, scoped_calendars, select_calendar_source,
};
use folio_mcp::mcp::serve_io;
use folio_mcp::model::AccountSource;

fn utc(rfc3339: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(rfc3339)
        .expect("valid rfc3339")
        .to_utc()
}

#[test]
fn eds_catalog_enforces_account_isolation_multi_hop_ancestors_and_caps() {
    let mut sources: Vec<(String, String)> = vec![
        (
            "goa-root-a".into(),
            "[Data Source]\nDisplayName=Work A\nEnabled=true\nParent=\n\
             [Collection]\nCalendarEnabled=true\nContactsEnabled=true\n\
             [GNOME Online Accounts]\nAccountId=account_a\n"
                .into(),
        ),
        (
            "goa-folder-a".into(),
            "[Data Source]\nDisplayName=Subfolder\nEnabled=true\nParent=goa-root-a\n".into(),
        ),
        (
            "cal-a-nested".into(),
            "[Data Source]\nDisplayName=Engineering\nEnabled=true\nParent=goa-folder-a\n\
             [Calendar]\nBackendName=caldav\nSelected=true\nOrder=2\n"
                .into(),
        ),
        (
            "goa-root-b".into(),
            "[Data Source]\nDisplayName=Personal B\nEnabled=true\nParent=\n\
             [GNOME Online Accounts]\nAccountId=account_b\n"
                .into(),
        ),
        (
            "cal-b-secret".into(),
            "[Data Source]\nDisplayName=Private B\nEnabled=true\nParent=goa-root-b\n\
             [Calendar]\nBackendName=caldav\nSelected=true\nOrder=1\n"
                .into(),
        ),
        (
            "local-cal".into(),
            "[Data Source]\nDisplayName=Personal Local\nEnabled=true\nParent=local-stub\n\
             [Calendar]\nBackendName=local\n"
                .into(),
        ),
        (
            "local-book".into(),
            "[Data Source]\nDisplayName=Personal Contacts\nEnabled=true\nParent=local-stub\n\
             [Address Book]\nBackendName=local\n"
                .into(),
        ),
    ];

    let catalog = parse_eds_catalog(&sources);

    // Multi-hop ancestor chain inherits GOA account_a.
    let cals_a = scoped_calendars(&catalog, Some("account_a"));
    assert_eq!(cals_a.len(), 1);
    assert_eq!(cals_a[0].uid, "cal-a-nested");

    // Account isolation: account_a cannot select account_b's calendar UID or local UID.
    assert!(select_calendar_source(&cals_a, Some("eds:cal-a-nested")).is_ok());
    assert!(select_calendar_source(&cals_a, Some("cal-a-nested")).is_ok());
    assert!(select_calendar_source(&cals_a, Some("eds:cal-b-secret")).is_err());
    assert!(select_calendar_source(&cals_a, Some("eds:local-cal")).is_err());
    assert!(select_calendar_source(&cals_a, Some("eds:")).is_err());
    assert!(select_calendar_source(&cals_a, Some("eds:bad\nuid")).is_err());

    // Local summary exposes non-GOA capabilities cleanly.
    let summary = local_account_summary(&catalog).expect("local eds account");
    assert_eq!(summary.id, EDS_LOCAL_ACCOUNT_ID);
    assert_eq!(summary.source, AccountSource::EvolutionDataServer);
    assert!(summary.capabilities.calendar);
    assert!(summary.capabilities.contacts);
    assert!(!summary.capabilities.mail);
    assert!(!summary.capabilities.tasks);

    // Enforce MAX_EDS_CALENDARS and MAX_EDS_ADDRESSBOOKS caps on oversized registries.
    for i in 0..100 {
        sources.push((
            format!("extra-cal-{i}"),
            format!("[Data Source]\nDisplayName=Cal {i}\n[Calendar]\nBackendName=local\n"),
        ));
        sources.push((
            format!("extra-ab-{i}"),
            format!("[Data Source]\nDisplayName=Book {i}\n[Address Book]\nBackendName=local\n"),
        ));
    }
    let capped = parse_eds_catalog(&sources);
    assert_eq!(capped.calendars.len(), MAX_EDS_CALENDARS);
    assert_eq!(capped.addressbooks.len(), MAX_EDS_ADDRESSBOOKS);
}

#[test]
fn eds_catalog_fails_closed_on_missing_parent_deep_chains_and_oversized_ini() {
    // 1. Unknown missing parent (e.g. a dropped GOA collection) must NEVER leak into eds_local.
    let orphaned = vec![(
        "orphan-cal",
        "[Data Source]\nDisplayName=Orphan\nEnabled=true\nParent=missing-goa-collection\n\
         [Calendar]\nBackendName=caldav\n",
    )];
    let cat = parse_eds_catalog(&orphaned);
    assert_eq!(cat.calendars.len(), 0);

    // 2. Built-in local-stub explicitly disabled in SourceManager must still disable children.
    let disabled_local_stub = vec![
        (
            "local-stub",
            "[Data Source]\nDisplayName=On This Computer\nEnabled=false\nParent=\n",
        ),
        (
            "system-calendar",
            "[Data Source]\nDisplayName=Personal\nEnabled=true\nParent=local-stub\n\
             [Calendar]\nBackendName=local\n",
        ),
    ];
    assert_eq!(parse_eds_catalog(&disabled_local_stub).calendars.len(), 0);

    // 3. Ancestor chain exceeding MAX_PARENT_HOPS (16) fails closed.
    let mut deep: Vec<(String, String)> = Vec::new();
    deep.push((
        "root-0".into(),
        "[Data Source]\nDisplayName=Root\nEnabled=true\nParent=\n\
         [GNOME Online Accounts]\nAccountId=account_deep\n"
            .into(),
    ));
    for i in 1..=18 {
        deep.push((
            format!("node-{i}"),
            format!(
                "[Data Source]\nDisplayName=Node {i}\nEnabled=true\nParent={}\n",
                if i == 1 {
                    "root-0".to_string()
                } else {
                    format!("node-{}", i - 1)
                }
            ),
        ));
    }
    deep.push((
        "deep-cal".into(),
        "[Data Source]\nDisplayName=Too Deep\nEnabled=true\nParent=node-18\n\
         [Calendar]\nBackendName=caldav\n"
            .into(),
    ));
    assert_eq!(parse_eds_catalog(&deep).calendars.len(), 0);

    // 4. Oversized Source.Data (> 256 KiB) fails closed rather than truncating Enabled=false.
    let huge_ini = format!(
        "[Data Source]\nDisplayName=Huge\n[Calendar]\nBackendName=local\n#{}\nEnabled=false\n",
        "x".repeat(260 * 1024)
    );
    assert_eq!(
        parse_eds_catalog(&[("huge-cal", huge_ini.as_str())])
            .calendars
            .len(),
        0
    );
}

#[test]
fn eds_vevent_expansion_hydrates_moved_and_cancelled_recurrence_overrides_without_duplicates() {
    // Real EDS GetObjectList returns bare BEGIN:VEVENT...END:VEVENT strings (no VCALENDAR wrapper).
    let master = "BEGIN:VEVENT\r\n\
UID:weekly-sync@example.com\r\n\
SUMMARY:Weekly Sync\r\n\
DTSTART;TZID=America/Chicago:20261207T090000\r\n\
DTEND;TZID=America/Chicago:20261207T093000\r\n\
RRULE:FREQ=DAILY;COUNT=4\r\n\
END:VEVENT\r\n";

    // Dec 8 instance was rescheduled OUTSIDE the Dec 7..10 window (moved to Dec 20) —
    // EDS's occur-in-time-range? for Dec 7..10 returns the master without this detached override,
    // so our batched uid? hydration fetches it and suppresses Dec 8!
    let moved_out_override = "BEGIN:VEVENT\r\n\
UID:weekly-sync@example.com\r\n\
RECURRENCE-ID;TZID=America/Chicago:20261208T090000\r\n\
SUMMARY:Weekly Sync (Moved to Dec 20)\r\n\
DTSTART;TZID=America/Chicago:20261220T140000\r\n\
DTEND;TZID=America/Chicago:20261220T143000\r\n\
END:VEVENT\r\n";

    // Dec 9 instance was cancelled.
    let cancelled_override = "BEGIN:VEVENT\r\n\
UID:weekly-sync@example.com\r\n\
RECURRENCE-ID;TZID=America/Chicago:20261209T090000\r\n\
STATUS:CANCELLED\r\n\
SUMMARY:Weekly Sync\r\n\
DTSTART;TZID=America/Chicago:20261209T090000\r\n\
DTEND;TZID=America/Chicago:20261209T093000\r\n\
END:VEVENT\r\n";

    // Standalone one-off event in the window.
    let standalone = "BEGIN:VEVENT\r\n\
UID:lunch-dec-8@example.com\r\n\
SUMMARY:Team Lunch\r\n\
DTSTART:20261208T180000Z\r\n\
DTEND:20261208T190000Z\r\n\
END:VEVENT\r\n";

    let initial = vec![master.to_string(), standalone.to_string()];
    let recurring_uids = extract_recurring_uids(&initial);
    assert_eq!(recurring_uids, vec!["weekly-sync@example.com"]);
    assert_eq!(
        build_uid_batch_sexp(&recurring_uids),
        Some(r#"(uid? "weekly-sync@example.com")"#.to_string())
    );

    // Hydrated batch returns master + all detached overrides (plus a duplicate master to verify dedup).
    let hydrated = vec![
        master.to_string(),
        master.to_string(),
        moved_out_override.to_string(),
        cancelled_override.to_string(),
    ];

    let cal_id = format_eds_calendar_id("cal-work");
    let events = expand_eds_vevents(
        &initial,
        &hydrated,
        &cal_id,
        utc("2026-12-07T00:00:00Z"),
        utc("2026-12-11T00:00:00Z"),
        25,
        2048,
    );

    // Expected: Dec 7 Weekly Sync, Dec 8 Team Lunch, Dec 9 Weekly Sync (status=CANCELLED),
    // and Dec 10 Weekly Sync. The moved-out Dec 8 Weekly Sync (rescheduled to Dec 20) MUST NOT appear!
    assert_eq!(events.len(), 4, "unexpected events: {events:#?}");
    assert_eq!(events[0].uid, "weekly-sync@example.com");
    assert_eq!(events[0].calendar_id, "eds:cal-work");
    assert_eq!(
        events[0].start.as_deref(),
        Some("2026-12-07T09:00:00 [America/Chicago]")
    );
    assert_eq!(events[1].uid, "lunch-dec-8@example.com");
    assert_eq!(events[2].uid, "weekly-sync@example.com");
    assert_eq!(events[2].status.as_deref(), Some("CANCELLED"));
    assert_eq!(
        events[2].start.as_deref(),
        Some("2026-12-09T09:00:00 [America/Chicago]")
    );
    assert_eq!(events[3].uid, "weekly-sync@example.com");
    assert_eq!(
        events[3].start.as_deref(),
        Some("2026-12-10T09:00:00 [America/Chicago]")
    );
}

#[test]
fn eds_recurring_uid_extraction_caps_hydration_batch_size() {
    let objects: Vec<String> = (0..(MAX_RECURRING_UID_HYDRATION + 20))
        .map(|i| {
            format!(
                "BEGIN:VEVENT\r\nUID:series-{i}\r\nDTSTART:20261208T100000Z\r\nRRULE:FREQ=DAILY;COUNT=2\r\nEND:VEVENT\r\n"
            )
        })
        .collect();
    let uids = extract_recurring_uids(&objects);
    assert_eq!(uids.len(), MAX_RECURRING_UID_HYDRATION);
}

#[test]
fn eds_contacts_search_and_exact_lookup_dedup_filter_and_sort() {
    let book1 = vec![
        "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c-ada\r\nFN:Ada Lovelace\r\nEMAIL:ada@analytical.org\r\nORG:Engine Labs\r\nNOTE:Pioneer\r\nEND:VCARD\r\n".to_string(),
        "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:c-grace\r\nFN:Grace Hopper\r\nEMAIL:grace@navy.mil\r\nTEL:+1-555-0101\r\nTITLE:Rear Admiral\r\nEND:VCARD\r\n".to_string(),
    ];
    let book2 = vec![
        // Duplicate UID in second address book should be deduplicated.
        "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:C-ADA\r\nFN:Ada Lovelace\r\nEMAIL:ada@analytical.org\r\nEND:VCARD\r\n".to_string(),
        "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c-alan\r\nFN:Alan Turing\r\nEMAIL:alan@bletchley.uk\r\nEND:VCARD\r\n".to_string(),
    ];

    let all = collect_eds_contacts_search(&[book1.clone(), book2.clone()], None, 10, 512);
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].full_name, "Ada Lovelace");
    assert_eq!(all[1].full_name, "Alan Turing");
    assert_eq!(all[2].full_name, "Grace Hopper");

    let filtered = collect_eds_contacts_search(&[book1.clone(), book2], Some("admiral"), 10, 512);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].id, "c-grace");

    let by_uid = find_eds_contact_exact(&book1, "C-ADA", 512).expect("by uid");
    assert_eq!(by_uid.full_name, "Ada Lovelace");

    let by_email = find_eds_contact_exact(&book1, "GRACE@NAVY.MIL", 512).expect("by email");
    assert_eq!(by_email.id, "c-grace");

    assert!(find_eds_contact_exact(&book1, "nobody@example.com", 512).is_none());
}

#[test]
fn eds_sexp_and_config_parsing_handle_injection_and_window_validation() {
    // Config defaults to evolution_data_server = false and parses explicit true cleanly.
    let default_cfg: AppConfig = toml::from_str("").expect("default config");
    assert!(!default_cfg.discovery.evolution_data_server);

    let enabled_cfg: AppConfig =
        toml::from_str("[discovery]\nevolution_data_server = true\n").expect("eds config");
    assert!(enabled_cfg.discovery.evolution_data_server);

    // Event window validation matches CalDAV RFC 4791 rules.
    let now = utc("2026-12-08T12:00:00Z");
    assert!(resolve_eds_event_window(Some("2026-12-10"), Some("2026-12-08"), now).is_err());
    let (s, e, sexp) = resolve_eds_event_window(Some("2026-12-08"), Some("2026-12-10"), now)
        .expect("valid window");
    assert_eq!(sexp, build_time_range_sexp(s, e));

    // S-expression injection neutralization.
    let evil = r#"" ) (or #t "")"#;
    assert_eq!(
        build_contact_search_sexp(Some(evil)),
        format!(
            r#"(contains "x-evolution-any-field" "{}")"#,
            escape_sexp_string(evil)
        )
    );
    assert!(build_contact_email_sexp("a\"b@example.com").contains(r#"a\"b@example.com"#));

    // Bus name & target validation.
    assert_eq!(parse_eds_calendar_id("eds:abc-123"), Some("abc-123"));
    assert!(
        validate_eds_backend_target(
            "/org/gnome/evolution/dataserver/Subprocess/1/2",
            "org.gnome.evolution.dataserver.Subprocess.Backend.Calendarx123"
        )
        .is_ok()
    );
    assert_eq!(
        pick_eds_bus_name(
            &[
                "org.gnome.evolution.dataserver.Sources5".into(),
                "org.gnome.evolution.dataserver.Sources6".into(),
            ],
            "org.gnome.evolution.dataserver.Sources",
            "org.gnome.evolution.dataserver.Sources5"
        ),
        "org.gnome.evolution.dataserver.Sources6"
    );
}

fn fastmail_manager(writes: WritesConfig) -> AccountManager {
    AccountManager::new(AppConfig {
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
    })
}

#[tokio::test]
async fn mcp_rejects_eds_calendar_ids_on_manual_accounts_and_caldav_writes() {
    let manager = fastmail_manager(WritesConfig {
        calendar: true,
        ..WritesConfig::default()
    });

    let mut reqs = Vec::new();
    let mut id = 1;
    for cal_id in ["eds:system-calendar", "EDS:system-calendar"] {
        reqs.push(json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {
                "name": "list_events",
                "arguments": {
                    "account": "fastmail", "calendar_id": cal_id,
                    "start": "2026-12-08", "end": "2026-12-10"
                }
            }
        }));
        id += 1;
        reqs.push(json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {
                "name": "create_event",
                "arguments": {
                    "account": "fastmail", "calendar_id": cal_id,
                    "summary": "Sync", "start": "2026-12-09T10:00:00Z"
                }
            }
        }));
        id += 1;
        reqs.push(json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {
                "name": "delete_event",
                "arguments": {
                    "account": "fastmail", "calendar_id": cal_id, "uid": "evt-1"
                }
            }
        }));
        id += 1;
    }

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
        if idx % 3 == 0 {
            assert!(text.contains("eds:"), "unexpected reply {idx}: {reply}");
        } else {
            assert!(
                text.contains("read-only local cache"),
                "unexpected reply {idx}: {reply}"
            );
        }
    }
}

#[test]
fn eds_ini_fails_closed_on_key_order_malformed_goa_and_invalid_booleans() {
    let long_parent = "p".repeat(300);
    let long_goa_id = "g".repeat(300);
    let sources = vec![
        // 1. Oversized Parent listed BEFORE Enabled=true must still fail closed (never leak to eds_local).
        (
            "reordered-parent-cal".to_string(),
            format!(
                "[Data Source]\nDisplayName=Leak\nParent={long_parent}\nEnabled=true\n\
                 [Calendar]\nBackendName=caldav\n"
            ),
        ),
        // 2. [GNOME Online Accounts] with missing AccountId fails closed, suppressing children too.
        (
            "goa-missing-id".to_string(),
            "[Data Source]\nDisplayName=Broken GOA\nEnabled=true\nParent=\n\
             [GNOME Online Accounts]\n"
                .to_string(),
        ),
        (
            "child-of-missing-goa".to_string(),
            "[Data Source]\nDisplayName=Child Cal\nEnabled=true\nParent=goa-missing-id\n\
             [Calendar]\nBackendName=caldav\n"
                .to_string(),
        ),
        // 3. [GNOME Online Accounts] with empty or control-only AccountId fails closed.
        (
            "goa-empty-id".to_string(),
            "[Data Source]\nDisplayName=Empty GOA\nEnabled=true\nParent=\n\
             [GNOME Online Accounts]\nAccountId=\n"
                .to_string(),
        ),
        (
            "child-of-empty-goa".to_string(),
            "[Data Source]\nDisplayName=Child Book\nEnabled=true\nParent=goa-empty-id\n\
             [Address Book]\nBackendName=carddav\n"
                .to_string(),
        ),
        (
            "goa-ctrl-id".to_string(),
            "[Data Source]\nDisplayName=Ctrl GOA\nEnabled=true\nParent=\n\
             [GNOME Online Accounts]\nAccountId=\\n\\t\n"
                .to_string(),
        ),
        (
            "child-of-ctrl-goa".to_string(),
            "[Data Source]\nDisplayName=Child Ctrl\nEnabled=true\nParent=goa-ctrl-id\n\
             [Calendar]\nBackendName=caldav\n"
                .to_string(),
        ),
        // 4. Oversized AccountId fails closed instead of truncating with a suffix.
        (
            "goa-long-id".to_string(),
            format!(
                "[Data Source]\nDisplayName=Long GOA\nEnabled=true\nParent=\n\
                 [GNOME Online Accounts]\nAccountId={long_goa_id}\n"
            ),
        ),
        (
            "child-of-long-goa".to_string(),
            "[Data Source]\nDisplayName=Child Long\nEnabled=true\nParent=goa-long-id\n\
             [Calendar]\nBackendName=caldav\n"
                .to_string(),
        ),
        // 5. Unparseable booleans in Enabled / CalendarEnabled / ContactsEnabled fail closed.
        (
            "bad-enabled".to_string(),
            "[Data Source]\nDisplayName=BadBool\nEnabled=maybe\nParent=\n\
             [Calendar]\nBackendName=local\n"
                .to_string(),
        ),
        (
            "bad-col-bool".to_string(),
            "[Data Source]\nDisplayName=BadCol\nEnabled=true\nParent=\n\
             [Collection]\nCalendarEnabled=maybe\nContactsEnabled=maybe\n"
                .to_string(),
        ),
        (
            "child-of-bad-col".to_string(),
            "[Data Source]\nDisplayName=BadColChild\nEnabled=true\nParent=bad-col-bool\n\
             [Calendar]\nBackendName=local\n[Address Book]\nBackendName=local\n"
                .to_string(),
        ),
    ];

    let catalog = parse_eds_catalog(&sources);
    assert!(
        catalog.calendars.is_empty(),
        "no malformed source may leak into calendars: {:?}",
        catalog.calendars
    );
    assert!(
        catalog.addressbooks.is_empty(),
        "no malformed source may leak into addressbooks: {:?}",
        catalog.addressbooks
    );
}

#[test]
fn eds_catalog_excludes_birthdays_contacts_calendar_and_preserves_local_default() {
    let sources = vec![
        (
            "contacts-stub",
            "[Data Source]\nDisplayName=Contacts\nEnabled=true\nParent=\n",
        ),
        (
            "birthdays",
            "[Data Source]\nDisplayName=Birthdays & Anniversaries\nEnabled=true\n\
             Parent=contacts-stub\n[Calendar]\nBackendName=contacts\nSelected=true\n",
        ),
        (
            "local-stub",
            "[Data Source]\nDisplayName=On This Computer\nEnabled=true\nParent=\n",
        ),
        (
            "system-calendar",
            "[Data Source]\nDisplayName=Personal\nEnabled=true\nParent=local-stub\n\
             [Calendar]\nBackendName=local\nSelected=true\n",
        ),
    ];

    let catalog = parse_eds_catalog(&sources);
    let local = catalog.local_calendars();
    assert_eq!(local.len(), 1, "birthdays must be excluded: {local:?}");
    assert_eq!(local[0].uid, "system-calendar");
    assert_eq!(
        select_calendar_source(&local, None)
            .expect("default local")
            .uid,
        "system-calendar"
    );

    // Even when contacts-stub is omitted from a partial fixture, a child referencing
    // contacts-stub must fail closed instead of being treated as a built-in local stub.
    let orphaned_contacts_stub = vec![(
        "orphan-under-contacts-stub",
        "[Data Source]\nDisplayName=Orphan\nEnabled=true\nParent=contacts-stub\n\
         [Calendar]\nBackendName=local\n",
    )];
    assert_eq!(
        parse_eds_catalog(&orphaned_contacts_stub).calendars.len(),
        0
    );
}

#[test]
fn eds_vevent_hydration_never_starves_initial_events_or_drops_masters() {
    // >MAX_COLLECTED_EDS_EVENTS historical overrides in `hydrated` (with NO master for
    // `long-series`) must NEVER starve `standalone` or drop `long-series` master from `initial`.
    let long_master = "BEGIN:VEVENT\r\n\
UID:long-series@example.com\r\n\
SUMMARY:Daily Standup\r\n\
DTSTART:20261208T150000Z\r\n\
DTEND:20261208T153000Z\r\n\
RRULE:FREQ=DAILY;COUNT=2\r\n\
END:VEVENT\r\n";

    let standalone = "BEGIN:VEVENT\r\n\
UID:standalone@example.com\r\n\
SUMMARY:Design Review\r\n\
DTSTART:20261208T180000Z\r\n\
DTEND:20261208T190000Z\r\n\
END:VEVENT\r\n";

    let initial = vec![long_master.to_string(), standalone.to_string()];
    let mut hydrated = Vec::with_capacity(MAX_COLLECTED_EDS_EVENTS + 100);
    for i in 0..(MAX_COLLECTED_EDS_EVENTS + 100) {
        let day = (i % 28) + 1;
        let hour = (i / 28) % 24;
        let min = (i / (28 * 24)) % 60;
        hydrated.push(format!(
            "BEGIN:VEVENT\r\n\
UID:long-series@example.com\r\n\
RECURRENCE-ID:202001{day:02}T{hour:02}{min:02}00Z\r\n\
SUMMARY:Historical Override {i}\r\n\
DTSTART:202001{day:02}T{hour:02}{min:02}00Z\r\n\
DTEND:202001{day:02}T{hour:02}{min:02}30Z\r\n\
END:VEVENT\r\n"
        ));
    }

    let events = expand_eds_vevents(
        &initial,
        &hydrated,
        "eds:cal-work",
        utc("2026-12-08T00:00:00Z"),
        utc("2026-12-10T00:00:00Z"),
        25,
        2048,
    );
    assert!(
        events.iter().any(|e| e.uid == "standalone@example.com"),
        "standalone initial event must not be starved by hydrated overrides: {events:#?}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.uid == "long-series@example.com")
            .count(),
        2,
        "recurring master from initial must not be dropped when hydrated hits cap: {events:#?}"
    );
}

#[test]
fn eds_vevent_extracts_and_hydrates_recurrence_id_series_and_detached_overrides() {
    // RECURRENCE-ID overrides (both Form A THISANDFUTURE with RRULE and detached overrides
    // without DTEND/DURATION) must have their UIDs extracted for family hydration.
    let taf_restart = "BEGIN:VEVENT\r\n\
UID:taf-series@example.com\r\n\
RECURRENCE-ID;RANGE=THISANDFUTURE:20261208T100000Z\r\n\
SUMMARY:Restarted Series\r\n\
DTSTART:20261208T110000Z\r\n\
RRULE:FREQ=DAILY;COUNT=2\r\n\
END:VEVENT\r\n";

    let detached_no_end = "BEGIN:VEVENT\r\n\
UID:detached-series@example.com\r\n\
RECURRENCE-ID:20261201T140000Z\r\n\
SUMMARY:Moved Into Window\r\n\
DTSTART:20261208T140000Z\r\n\
END:VEVENT\r\n";

    let uids = extract_recurring_uids(&[taf_restart.to_string(), detached_no_end.to_string()]);
    assert_eq!(
        uids,
        vec![
            "taf-series@example.com".to_string(),
            "detached-series@example.com".to_string()
        ]
    );

    let taf_master = "BEGIN:VEVENT\r\n\
UID:taf-series@example.com\r\n\
SUMMARY:Original Series\r\n\
DTSTART:20261201T100000Z\r\n\
DTEND:20261201T104500Z\r\n\
RRULE:FREQ=DAILY;COUNT=20\r\n\
END:VEVENT\r\n";

    let taf_cancelled_sibling = "BEGIN:VEVENT\r\n\
UID:taf-series@example.com\r\n\
RECURRENCE-ID:20261209T110000Z\r\n\
STATUS:CANCELLED\r\n\
SUMMARY:Restarted Series\r\n\
DTSTART:20261209T110000Z\r\n\
DTEND:20261209T114500Z\r\n\
END:VEVENT\r\n";

    let detached_master = "BEGIN:VEVENT\r\n\
UID:detached-series@example.com\r\n\
SUMMARY:Original Detached\r\n\
DTSTART:20261201T140000Z\r\n\
DTEND:20261201T150000Z\r\n\
RRULE:FREQ=MONTHLY;COUNT=2\r\n\
END:VEVENT\r\n";

    let hydrated_family = vec![
        taf_master.to_string(),
        taf_restart.to_string(),
        taf_cancelled_sibling.to_string(),
        detached_master.to_string(),
        detached_no_end.to_string(),
    ];
    let hydrated_events = expand_eds_vevents(
        &[taf_restart.to_string(), detached_no_end.to_string()],
        &hydrated_family,
        "eds:cal-work",
        utc("2026-12-08T00:00:00Z"),
        utc("2026-12-10T00:00:00Z"),
        25,
        2048,
    );

    let detached_out = hydrated_events
        .iter()
        .find(|e| e.uid == "detached-series@example.com")
        .expect("detached override present");
    assert_eq!(
        detached_out.end.as_deref(),
        Some("2026-12-08T15:00:00Z"),
        "detached override without DTEND must inherit hydrated master duration"
    );
    assert!(
        hydrated_events.iter().any(|e| {
            e.uid == "taf-series@example.com" && e.status.as_deref() == Some("CANCELLED")
        }),
        "hydrated cancelled sibling override for Form A series must be applied: {hydrated_events:#?}"
    );
}
