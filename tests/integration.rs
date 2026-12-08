//! Integration tests for MCP stdio framing, CalDAV, CardDAV, and Google Tasks clients.

use std::io::Cursor;

use serde_json::{Value, json};
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use folio_mcp::accounts::AccountManager;
use folio_mcp::caldav;
use folio_mcp::carddav;
use folio_mcp::config::{
    AppConfig, DiscoveryConfig, ManualAccountConfig, SafetyConfig, WritesConfig,
};
use folio_mcp::mcp::serve_io;
use folio_mcp::model::{AuthMethod, HttpEndpoint};
use folio_mcp::sanitize::SecretString;
use folio_mcp::tasks;

fn test_endpoint(base_url: String) -> HttpEndpoint {
    HttpEndpoint {
        base_url,
        auth: AuthMethod::OAuth2Bearer {
            username: "tester@example.com".into(),
            access_token: SecretString::new("test-bearer-token"),
        },
    }
}

#[tokio::test]
async fn mcp_stdio_handshake_tools_list_and_accounts() {
    let config = AppConfig {
        safety: SafetyConfig::default(),
        writes: WritesConfig::default(),
        discovery: DiscoveryConfig {
            gnome_online_accounts: false,
            allow_accounts: Vec::new(),
            deny_accounts: Vec::new(),
        },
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
    };
    let manager = AccountManager::new(config);

    let input = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_accounts","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"unknown_tool","arguments":{}}}),
    ]
    .iter()
    .map(ToString::to_string)
    .collect::<Vec<_>>()
    .join("\n")
        + "\n";

    let mut out = Vec::new();
    serve_io(&manager, Cursor::new(input.into_bytes()), &mut out)
        .await
        .expect("serve_io");

    let text = String::from_utf8(out).expect("utf8");
    let replies: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid json line"))
        .collect();

    // 5 responses (notifications/initialized produces no response).
    assert_eq!(replies.len(), 5);
    assert_eq!(replies[0]["result"]["serverInfo"]["name"], "folio-mcp");
    assert_eq!(replies[1]["id"], 2);

    let tools = replies[2]["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(tools.len(), 11);
    assert!(
        tools
            .iter()
            .all(|t| t["annotations"]["readOnlyHint"] == true)
    );

    let accounts = replies[3]["result"]["structuredContent"]["accounts"]
        .as_array()
        .expect("accounts");
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0]["id"], "fastmail");
    assert_eq!(accounts[0]["capabilities"]["mail"], true);
    assert_eq!(accounts[0]["capabilities"]["calendar"], true);
    assert_eq!(accounts[0]["capabilities"]["contacts"], true);
    assert_eq!(accounts[0]["capabilities"]["tasks"], true);

    assert_eq!(replies[4]["result"]["isError"], true);
}

#[tokio::test]
async fn caldav_discovers_calendar_and_parses_events_and_vtodos() {
    let server = MockServer::start().await;

    let propfind_body = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
      <D:response>
        <D:href>/cal/primary/</D:href>
        <D:propstat>
          <D:prop>
            <D:displayname>Primary Calendar</D:displayname>
            <D:resourcetype><D:collection/><C:calendar/></D:resourcetype>
            <C:supported-calendar-component-set>
              <C:comp name="VEVENT"/>
              <C:comp name="VTODO"/>
            </C:supported-calendar-component-set>
          </D:prop>
        </D:propstat>
      </D:response>
    </D:multistatus>"#;

    let report_body = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
      <D:response>
        <D:href>/cal/primary/e1.ics</D:href>
        <D:propstat>
          <D:prop>
            <C:calendar-data>BEGIN:VCALENDAR
BEGIN:VEVENT
UID:e1
SUMMARY:Standup
DTSTART:20261208T150000Z
DTEND:20261208T151500Z
LOCATION:Zoom
END:VEVENT
BEGIN:VTODO
UID:t1
SUMMARY:Review PR
STATUS:NEEDS-ACTION
DUE:20261209T180000Z
END:VTODO
END:VCALENDAR</C:calendar-data>
          </D:prop>
        </D:propstat>
      </D:response>
    </D:multistatus>"#;

    Mock::given(method("PROPFIND"))
        .and(path("/cal/primary/"))
        .respond_with(ResponseTemplate::new(207).set_body_string(propfind_body))
        .mount(&server)
        .await;

    Mock::given(method("REPORT"))
        .and(path("/cal/primary/"))
        .respond_with(ResponseTemplate::new(207).set_body_string(report_body))
        .mount(&server)
        .await;

    let ep = test_endpoint(format!("{}/cal/primary/", server.uri()));
    let calendars = caldav::list_calendars(&ep).await.expect("list_calendars");
    assert_eq!(calendars.len(), 1);
    assert_eq!(calendars[0].name, "Primary Calendar");

    let events = caldav::list_events(
        &ep,
        Some(&calendars[0].id),
        Some("2026-12-08"),
        Some("2026-12-10"),
        10,
        4096,
    )
    .await
    .expect("list_events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].summary, "Standup");
    assert_eq!(events[0].location.as_deref(), Some("Zoom"));

    let vtodos = caldav::list_vtodo_tasks(&ep, &calendars[0].id, false, 10, 4096)
        .await
        .expect("list_vtodo_tasks");
    assert_eq!(vtodos.len(), 1);
    assert_eq!(vtodos[0].title, "Review PR");
}

#[tokio::test]
async fn carddav_searches_and_gets_contacts() {
    let server = MockServer::start().await;

    let propfind_body = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
      <D:response>
        <D:href>/contacts/default/</D:href>
        <D:propstat>
          <D:prop>
            <D:displayname>Contacts</D:displayname>
            <D:resourcetype><D:collection/><CARD:addressbook/></D:resourcetype>
          </D:prop>
        </D:propstat>
      </D:response>
    </D:multistatus>"#;

    let report_body = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
      <D:response>
        <D:href>/contacts/default/c1.vcf</D:href>
        <D:propstat>
          <D:prop>
            <CARD:address-data>BEGIN:VCARD
VERSION:3.0
UID:c-101
FN:Grace Hopper
EMAIL:grace@navy.mil
ORG:US Navy
END:VCARD</CARD:address-data>
          </D:prop>
        </D:propstat>
      </D:response>
    </D:multistatus>"#;

    Mock::given(method("PROPFIND"))
        .and(path("/contacts/default/"))
        .respond_with(ResponseTemplate::new(207).set_body_string(propfind_body))
        .mount(&server)
        .await;

    Mock::given(method("REPORT"))
        .and(path("/contacts/default/"))
        .respond_with(ResponseTemplate::new(207).set_body_string(report_body))
        .mount(&server)
        .await;

    let ep = test_endpoint(format!("{}/contacts/default/", server.uri()));
    let found = carddav::search_contacts(&ep, Some("hopper"), 10, 1024)
        .await
        .expect("search_contacts");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].full_name, "Grace Hopper");

    let by_email = carddav::get_contact(&ep, "grace@navy.mil", 1024)
        .await
        .expect("get_contact");
    assert_eq!(by_email.id, "c-101");
}

#[tokio::test]
async fn carddav_falls_back_to_propfind_and_multiget_when_query_rejected() {
    let server = MockServer::start().await;

    let propfind_depth0 = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
      <D:response>
        <D:href>/carddav/v1/principals/me/lists/default/</D:href>
        <D:propstat>
          <D:prop>
            <D:resourcetype><D:collection/><CARD:addressbook/></D:resourcetype>
          </D:prop>
        </D:propstat>
      </D:response>
    </D:multistatus>"#;

    let propfind_depth1 = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:">
      <D:response>
        <D:href>/carddav/v1/principals/me/lists/default/</D:href>
        <D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop></D:propstat>
      </D:response>
      <D:response>
        <D:href>/carddav/v1/principals/me/lists/default/ada</D:href>
        <D:propstat><D:prop><D:getetag>"1"</D:getetag></D:prop></D:propstat>
      </D:response>
    </D:multistatus>"#;

    let multiget_body = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
      <D:response>
        <D:href>/carddav/v1/principals/me/lists/default/ada</D:href>
        <D:propstat>
          <D:prop>
            <CARD:address-data>BEGIN:VCARD
VERSION:3.0
UID:ada-1
FN:Ada Lovelace
EMAIL:ada@example.com
END:VCARD</CARD:address-data>
          </D:prop>
        </D:propstat>
      </D:response>
    </D:multistatus>"#;

    Mock::given(method("PROPFIND"))
        .and(path("/carddav/v1/principals/me/lists/default/"))
        .and(header("Depth", "0"))
        .respond_with(ResponseTemplate::new(207).set_body_string(propfind_depth0))
        .mount(&server)
        .await;

    Mock::given(method("PROPFIND"))
        .and(path("/carddav/v1/principals/me/lists/default/"))
        .and(header("Depth", "1"))
        .respond_with(ResponseTemplate::new(207).set_body_string(propfind_depth1))
        .mount(&server)
        .await;

    Mock::given(method("REPORT"))
        .and(path("/carddav/v1/principals/me/lists/default/"))
        .and(body_string_contains("addressbook-query"))
        .respond_with(ResponseTemplate::new(400).set_body_string("INVALID_ARGUMENT"))
        .mount(&server)
        .await;

    Mock::given(method("REPORT"))
        .and(path("/carddav/v1/principals/me/lists/default/"))
        .and(body_string_contains("addressbook-multiget"))
        .respond_with(ResponseTemplate::new(207).set_body_string(multiget_body))
        .mount(&server)
        .await;

    let ep = test_endpoint(format!(
        "{}/carddav/v1/principals/me/lists/default/",
        server.uri()
    ));
    let found = carddav::search_contacts(&ep, Some("ada"), 10, 1024)
        .await
        .expect("fallback search_contacts");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].full_name, "Ada Lovelace");
}

#[tokio::test]
async fn google_tasks_lists_and_items_parse_cleanly() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/tasks/v1/users/@me/lists"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": "list-1", "title": "My Tasks" }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/tasks/v1/lists/list-1/tasks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "id": "task-1",
                "title": "Buy coffee beans",
                "notes": "Light roast",
                "status": "needsAction",
                "due": "2026-12-09T00:00:00.000Z"
            }]
        })))
        .mount(&server)
        .await;

    let ep = test_endpoint(format!("{}/tasks/v1", server.uri()));
    let lists = tasks::list_task_lists(&ep, true)
        .await
        .expect("list_task_lists");
    assert_eq!(lists.len(), 1);
    assert_eq!(lists[0].name, "My Tasks");

    let items = tasks::list_tasks(&ep, true, Some("list-1"), false, 10, 1024)
        .await
        .expect("list_tasks");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "Buy coffee beans");
    assert_eq!(items[0].notes.as_deref(), Some("Light roast"));
}
