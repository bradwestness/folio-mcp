//! Integration tests for MCP stdio framing, CalDAV, CardDAV, and Google Tasks clients.

use std::io::Cursor;

use serde_json::{Value, json};
use wiremock::matchers::{
    body_string_contains, header, method, path, query_param, query_param_is_missing,
};
use wiremock::{Mock, MockServer, ResponseTemplate};

use folio_mcp::accounts::AccountManager;
use folio_mcp::caldav;
use folio_mcp::carddav;
use folio_mcp::config::{
    AppConfig, DiscoveryConfig, ManualAccountConfig, SafetyConfig, WritesConfig,
};
use folio_mcp::mcp::{MAX_MCP_RESPONSE_BYTES, serve_io};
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
        .and(header("Depth", "0"))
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

#[tokio::test]
async fn http_error_redacts_echoed_tokens_and_basic_creds_on_non_auth_statuses() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/tasks/v1/users/@me/lists"))
        .respond_with(
            ResponseTemplate::new(500)
                .set_body_string("upstream error echoing test-bearer-token in payload"),
        )
        .mount(&server)
        .await;

    let bearer_ep = test_endpoint(format!("{}/tasks/v1", server.uri()));
    let bearer_err = tasks::list_task_lists(&bearer_ep, true)
        .await
        .expect_err("500 must fail");
    let bearer_msg = bearer_err.to_string();
    assert!(bearer_msg.contains("500"));
    assert!(!bearer_msg.contains("test-bearer-token"));

    Mock::given(method("PROPFIND"))
        .and(path("/dav/cal/"))
        .respond_with(
            ResponseTemplate::new(400)
                .set_body_string("rejected Authorization: Basic YWxpY2U6c3VwZXItc2VjcmV0"),
        )
        .mount(&server)
        .await;

    let basic_ep = HttpEndpoint {
        base_url: format!("{}/dav/cal/", server.uri()),
        auth: AuthMethod::Password {
            username: "alice".into(),
            password: SecretString::new("super-secret"),
        },
    };
    let basic_err = caldav::list_calendars(&basic_ep)
        .await
        .expect_err("400 must fail");
    let basic_msg = basic_err.to_string();
    assert!(basic_msg.contains("400"));
    assert!(!basic_msg.contains("YWxpY2U6c3VwZXItc2VjcmV0"));
    assert!(!basic_msg.contains("super-secret"));
}

#[tokio::test]
async fn carddav_propagates_auth_and_500_without_fallback_and_drops_cross_origin_hrefs() {
    let server = MockServer::start().await;
    let propfind_depth0 = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
      <D:response>
        <D:href>/contacts/auth/</D:href>
        <D:propstat><D:prop><D:resourcetype><D:collection/><CARD:addressbook/></D:resourcetype></D:prop></D:propstat>
      </D:response>
    </D:multistatus>"#;

    Mock::given(method("PROPFIND"))
        .and(path("/contacts/auth/"))
        .and(header("Depth", "0"))
        .respond_with(ResponseTemplate::new(207).set_body_string(propfind_depth0))
        .mount(&server)
        .await;
    Mock::given(method("REPORT"))
        .and(path("/contacts/auth/"))
        .respond_with(ResponseTemplate::new(401).set_body_string("unauthorized"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PROPFIND"))
        .and(path("/contacts/auth/"))
        .and(header("Depth", "1"))
        .respond_with(ResponseTemplate::new(207))
        .expect(0)
        .mount(&server)
        .await;

    let auth_ep = test_endpoint(format!("{}/contacts/auth/", server.uri()));
    let err = carddav::search_contacts(&auth_ep, Some("ada"), 10, 1024)
        .await
        .expect_err("401 must propagate immediately without fallback");
    assert!(err.to_string().contains("401"));

    // Verify cross-origin hrefs in PROPFIND Depth 1 are dropped before multiget.
    let propfind_depth1 = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:">
      <D:response>
        <D:href>http://169.254.169.254/latest/meta-data/</D:href>
        <D:propstat><D:prop><D:getetag>"bad"</D:getetag></D:prop></D:propstat>
      </D:response>
      <D:response>
        <D:href>/contacts/safe/good.vcf</D:href>
        <D:propstat><D:prop><D:getetag>"1"</D:getetag></D:prop></D:propstat>
      </D:response>
    </D:multistatus>"#;
    let multiget_resp = r#"<?xml version="1.0" encoding="utf-8"?>
    <D:multistatus xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
      <D:response>
        <D:href>/contacts/safe/good.vcf</D:href>
        <D:propstat><D:prop><CARD:address-data>BEGIN:VCARD
UID:good-1
FN:Good Contact
END:VCARD</CARD:address-data></D:prop></D:propstat>
      </D:response>
    </D:multistatus>"#;

    let safe_propfind0 = propfind_depth0.replace("/contacts/auth/", "/contacts/safe/");
    Mock::given(method("PROPFIND"))
        .and(path("/contacts/safe/"))
        .and(header("Depth", "0"))
        .respond_with(ResponseTemplate::new(207).set_body_string(safe_propfind0))
        .mount(&server)
        .await;
    Mock::given(method("REPORT"))
        .and(path("/contacts/safe/"))
        .and(body_string_contains("addressbook-query"))
        .respond_with(ResponseTemplate::new(400))
        .mount(&server)
        .await;
    Mock::given(method("PROPFIND"))
        .and(path("/contacts/safe/"))
        .and(header("Depth", "1"))
        .respond_with(ResponseTemplate::new(207).set_body_string(propfind_depth1))
        .mount(&server)
        .await;
    Mock::given(method("REPORT"))
        .and(path("/contacts/safe/"))
        .and(header("Depth", "0"))
        .and(body_string_contains("addressbook-multiget"))
        .and(body_string_contains("/contacts/safe/good.vcf"))
        .respond_with(ResponseTemplate::new(207).set_body_string(multiget_resp))
        .mount(&server)
        .await;

    let safe_ep = test_endpoint(format!("{}/contacts/safe/", server.uri()));
    let found = carddav::search_contacts(&safe_ep, None, 10, 1024)
        .await
        .expect("safe fallback");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, "good-1");

    let recorded = server.received_requests().await.expect("received requests");
    let multiget_reqs: Vec<String> = recorded
        .iter()
        .filter(|r| r.url.path() == "/contacts/safe/")
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .filter(|b| b.contains("addressbook-multiget"))
        .collect();
    assert_eq!(multiget_reqs.len(), 1);
    assert!(!multiget_reqs[0].contains("169.254.169.254"));
}

#[tokio::test]
async fn google_tasks_paginates_lists_and_sparse_filtered_items_and_clamps_max_results() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/tasks/v1/users/@me/lists"))
        .and(query_param("maxResults", "100"))
        .and(query_param_is_missing("pageToken"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": "list-1", "title": "Page 1 List" }],
            "nextPageToken": "lists-p2"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tasks/v1/users/@me/lists"))
        .and(query_param("maxResults", "100"))
        .and(query_param("pageToken", "lists-p2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": "list-2", "title": "Page 2 List" }]
        })))
        .mount(&server)
        .await;

    // Sparse page 1 (all filtered out by showCompleted=false) followed by active items on page 2.
    Mock::given(method("GET"))
        .and(path("/tasks/v1/lists/list-1/tasks"))
        .and(query_param("maxResults", "100"))
        .and(query_param("showCompleted", "false"))
        .and(query_param_is_missing("pageToken"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [],
            "nextPageToken": "tasks-p2"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tasks/v1/lists/list-1/tasks"))
        .and(query_param("maxResults", "100"))
        .and(query_param("showCompleted", "false"))
        .and(query_param("pageToken", "tasks-p2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [
                { "id": "t-active-1", "title": "Active 1", "status": "needsAction" },
                { "id": "t-active-2", "title": "Active 2", "status": "needsAction" }
            ]
        })))
        .mount(&server)
        .await;

    let ep = test_endpoint(format!("{}/tasks/v1", server.uri()));
    let lists = tasks::list_task_lists(&ep, true)
        .await
        .expect("paginated lists");
    assert_eq!(lists.len(), 2);
    assert_eq!(lists[1].id, "list-2");

    // Passing limit=250 must still clamp maxResults=100 and paginate past empty page 1.
    let items = tasks::list_tasks(&ep, true, Some("list-1"), false, 250, 1024)
        .await
        .expect("paginated tasks");
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].id, "t-active-1");
    assert_eq!(items[1].id, "t-active-2");

    // limit=0 returns immediately without sending an invalid maxResults=0 query.
    let zero = tasks::list_tasks(&ep, true, Some("list-1"), false, 0, 1024)
        .await
        .expect("zero limit");
    assert_eq!(zero.len(), 0);
}

#[tokio::test]
async fn caldav_list_events_rejects_invalid_time_range_before_http() {
    let ep = test_endpoint("https://dav.example.com/cal/primary/".into());
    let same = caldav::list_events(
        &ep,
        Some("/cal/primary/"),
        Some("2026-12-08"),
        Some("2026-12-08"),
        10,
        1024,
    )
    .await;
    assert!(same.is_err());

    let overflow = caldav::list_events(
        &ep,
        Some("/cal/primary/"),
        Some("9999-12-28"),
        None,
        10,
        1024,
    )
    .await;
    assert!(overflow.is_err());
}

#[tokio::test]
async fn dav_redacts_json_escaped_creds_bounds_discovery_href_and_short_circuits_vtodo_zero_limit()
{
    let server = MockServer::start().await;

    // 1. JSON-escaped `/` Basic credential (`bob:p?ssw0rd` -> `Ym9iOnA/c3N3MHJk`) and quoted auth.
    Mock::given(method("PROPFIND"))
        .and(path("/dav/escaped-err/"))
        .respond_with(
            ResponseTemplate::new(500)
                .set_body_string(r#"{"Authorization":"Ym9iOnA\/c3N3MHJk","detail":"bad"}"#),
        )
        .mount(&server)
        .await;

    let basic_ep = HttpEndpoint {
        base_url: format!("{}/dav/escaped-err/", server.uri()),
        auth: AuthMethod::Password {
            username: "bob".into(),
            password: SecretString::new("p?ssw0rd"),
        },
    };
    let err_msg = caldav::list_calendars(&basic_ep)
        .await
        .expect_err("500 must fail")
        .to_string();
    assert!(!err_msg.contains("Ym9iOnA"));
    assert!(!err_msg.contains("c3N3MHJk"));

    // 2. Malformed discovery `<href>` with invisible prompt-injection chars is sanitized and bounded.
    let bad_href_xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
        <D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
          <D:response>
            <D:href>/dav/root/</D:href>
            <D:propstat><D:prop>
              <C:calendar-home-set><D:href>http://[::1]:badport/inj&#xE0049;&#x202E;{}</D:href></C:calendar-home-set>
            </D:prop></D:propstat>
          </D:response>
        </D:multistatus>"#,
        "z".repeat(400)
    );
    Mock::given(method("PROPFIND"))
        .and(path("/dav/root/"))
        .respond_with(ResponseTemplate::new(207).set_body_string(bad_href_xml))
        .mount(&server)
        .await;

    let root_ep = test_endpoint(format!("{}/dav/root/", server.uri()));
    let href_err = caldav::list_calendars(&root_ep)
        .await
        .expect_err("malformed calendar-home-set href must fail")
        .to_string();
    assert!(!href_err.contains('\u{E0049}'));
    assert!(!href_err.contains('\u{202E}'));
    assert!(href_err.len() < 256, "unexpectedly long error: {href_err}");

    // 3. `list_vtodo_tasks` with `limit == 0` validates `calendar_id` and skips HTTP REPORT.
    Mock::given(method("REPORT"))
        .and(path("/dav/vtodo/"))
        .respond_with(ResponseTemplate::new(207))
        .expect(0)
        .mount(&server)
        .await;

    let vtodo_ep = test_endpoint(format!("{}/dav/vtodo/", server.uri()));
    let empty = caldav::list_vtodo_tasks(&vtodo_ep, "/dav/vtodo/", false, 0, 1024)
        .await
        .expect("limit 0 returns empty without REPORT");
    assert_eq!(empty.len(), 0);
    assert!(
        caldav::list_vtodo_tasks(&vtodo_ep, "https://evil.example/cal/", false, 0, 1024)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn dav_xml_and_google_tasks_json_parse_errors_redact_secrets_and_bound_reflection() {
    let server = MockServer::start().await;
    let active_token = "ya29.a0ARrdaM-active-oauth-secret-token-98765";
    let bearer_ep = |base_url: String| HttpEndpoint {
        base_url,
        auth: AuthMethod::OAuth2Bearer {
            username: "alice@example.com".into(),
            access_token: SecretString::new(active_token),
        },
    };

    // 1. Malformed WebDAV HTTP 207 XML reflecting invisible chars + huge tag name.
    let giant_xml = format!(
        "<D:multistatus></evil_\u{E0049}\u{202E}\u{200B}\x1B[31m_{}>",
        "m".repeat(64 * 1024)
    );
    Mock::given(method("PROPFIND"))
        .and(path("/dav/giant-xml/"))
        .respond_with(ResponseTemplate::new(207).set_body_string(giant_xml))
        .mount(&server)
        .await;
    let xml_err = caldav::list_calendars(&bearer_ep(format!("{}/dav/giant-xml/", server.uri())))
        .await
        .expect_err("malformed giant XML must fail")
        .to_string();
    assert!(!xml_err.contains('\u{E0049}'));
    assert!(!xml_err.contains('\u{202E}'));
    assert!(!xml_err.contains('\u{200B}'));
    assert!(!xml_err.contains('\x1B'));
    assert!(!xml_err.contains('\n'));
    assert!(xml_err.len() < 400, "XML error too long: {xml_err}");

    // 2. Malformed WebDAV HTTP 207 XML echoing active OAuth2 token inside an unmatched tag.
    let secret_xml = format!("<D:multistatus></leaked_{active_token}>");
    Mock::given(method("PROPFIND"))
        .and(path("/dav/secret-xml/"))
        .respond_with(ResponseTemplate::new(207).set_body_string(secret_xml))
        .mount(&server)
        .await;
    let secret_xml_err =
        caldav::list_calendars(&bearer_ep(format!("{}/dav/secret-xml/", server.uri())))
            .await
            .expect_err("malformed secret XML must fail")
            .to_string();
    assert!(
        !secret_xml_err.contains("ya29") && !secret_xml_err.contains("leaked_"),
        "leaked token in XML error: {secret_xml_err}"
    );
    assert!(
        secret_xml_err.contains("malformed WebDAV XML response"),
        "unexpected XML error: {secret_xml_err}"
    );

    // 3. HTTP 200 Google Tasks list JSON reflecting active OAuth2 token in unexpected string field.
    Mock::given(method("GET"))
        .and(path("/tasks/secret/users/@me/lists"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": format!("Upstream rejected Authorization: Bearer {active_token}")
        })))
        .mount(&server)
        .await;
    let list_secret_err =
        tasks::list_task_lists(&bearer_ep(format!("{}/tasks/secret", server.uri())), true)
            .await
            .expect_err("unexpected string for items must fail")
            .to_string();
    assert!(
        !list_secret_err.contains("ya29"),
        "leaked token in Google Tasks list JSON error: {list_secret_err}"
    );
    assert!(list_secret_err.contains("[response body redacted]"));

    // 4. HTTP 200 Google Tasks items JSON reflecting unrelated Authorization header + oversized payload.
    Mock::given(method("GET"))
        .and(path("/tasks/big/lists/list-1/tasks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": format!(
                "Authorization: Bearer foreign-tok-555; {}",
                "p".repeat(64 * 1024)
            )
        })))
        .mount(&server)
        .await;
    let items_err = tasks::list_tasks(
        &bearer_ep(format!("{}/tasks/big", server.uri())),
        true,
        Some("list-1"),
        false,
        10,
        1024,
    )
    .await
    .expect_err("unexpected string for tasks items must fail")
    .to_string();
    assert!(
        !items_err.contains("foreign-tok-555"),
        "failed to scrub generic Authorization header: {items_err}"
    );
    assert!(!items_err.contains('\n'));
    assert!(items_err.len() < 400, "JSON error too long: {items_err}");
}

fn empty_manager() -> AccountManager {
    AccountManager::new(AppConfig {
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
        http: folio_mcp::config::HttpConfig::default(),
        accounts: Vec::new(),
    })
}

async fn send_raw_mcp_lines(manager: &AccountManager, lines: &[&str]) -> Vec<Value> {
    let payload = lines.join("\n") + "\n";
    let mut out = Vec::new();
    serve_io(manager, Cursor::new(payload.into_bytes()), &mut out)
        .await
        .expect("serve_io");
    String::from_utf8(out)
        .expect("utf8")
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid json response line"))
        .collect()
}

#[tokio::test]
async fn mcp_jsonrpc_framing_validates_ids_version_batches_and_protocol_negotiation() {
    let manager = empty_manager();

    let replies = send_raw_mcp_lines(
        &manager,
        &[
            // Explicit id: null and non-scalar IDs must return -32600 with id: null (never dropped/echoed).
            r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}"#,
            // Structural errors on valid JSON must return -32600 preserving valid id (not -32700).
            r#"{"jsonrpc":"2.0","id":7,"method":123}"#,
            r#"{"jsonrpc":"1.0","id":8,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":9,"method":"ping","params":"bad"}"#,
            r#"{"jsonrpc":"2.0","id":10}"#,
            // Array params on MCP object method -> -32602 preserving id.
            r#"{"jsonrpc":"2.0","id":11,"method":"ping","params":[]}"#,
            // Unsolicited client responses must be ignored without replying.
            r#"{"jsonrpc":"2.0","id":12,"result":{}}"#,
            r#"{"jsonrpc":"2.0","id":13,"error":{"code":-32000,"message":"client err"}}"#,
            // Non-object valid JSON -> -32600 (not -32700).
            r#""just-a-string""#,
            // Empty batch -> -32600; notification-only batch -> no reply; mixed batch -> array.
            "[]",
            r#"[{"jsonrpc":"2.0","method":"notifications/initialized"}]"#,
            r#"[{"jsonrpc":"2.0","id":20,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]"#,
            // initialize version negotiation: known version kept, unknown falls back, wrong type -> -32602.
            r#"{"jsonrpc":"2.0","id":30,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
            r#"{"jsonrpc":"2.0","id":31,"method":"initialize","params":{"protocolVersion":"9999-01-01"}}"#,
            r#"{"jsonrpc":"2.0","id":32,"method":"initialize","params":{"protocolVersion":""}}"#,
            r#"{"jsonrpc":"2.0","id":33,"method":"initialize","params":{"protocolVersion":123}}"#,
        ],
    )
    .await;

    assert_eq!(replies.len(), 16);
    for (idx, reply) in replies.iter().enumerate().take(4) {
        assert_eq!(reply["error"]["code"], -32600, "case {idx}: {reply}");
        assert_eq!(reply["id"], Value::Null, "case {idx}: {reply}");
    }
    for (idx, expected_id) in [(4, 7), (5, 8), (6, 9), (7, 10)] {
        assert_eq!(replies[idx]["error"]["code"], -32600, "case {idx}");
        assert_eq!(replies[idx]["id"], expected_id, "case {idx}");
    }
    assert_eq!(replies[8]["error"]["code"], -32602);
    assert_eq!(replies[8]["id"], 11);
    assert_eq!(replies[9]["error"]["code"], -32600);
    assert_eq!(replies[10]["error"]["code"], -32600);

    let batch = replies[11].as_array().expect("batch array reply");
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0]["id"], 20);

    assert_eq!(replies[12]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(replies[13]["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(replies[14]["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(replies[15]["error"]["code"], -32602);
}

#[tokio::test]
async fn mcp_error_boundary_sanitizes_redacts_and_bounds_messages() {
    let manager = empty_manager();
    let long_secret_method = format!(
        "bad\u{E0049}\u{202E}\x1B[31m Authorization: Bearer secret-method-tok {}",
        "m".repeat(1_000)
    );
    let method_req = json!({"jsonrpc":"2.0","id":1,"method":long_secret_method}).to_string();

    let bad_json = format!(
        r#"{{"jsonrpc":"2.0", "payload":"Bearer raw-parse-tok-{}"#,
        "p".repeat(1_000)
    );

    let bad_account = format!(
        "acct\u{200B}\u{E0049}\u{202E} Authorization: Bearer secret-acct-tok Basic dXNlcjpwYXNz {}",
        "a".repeat(300)
    );
    let tool_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "list_mailboxes", "arguments": { "account": bad_account } }
    })
    .to_string();

    let replies = send_raw_mcp_lines(&manager, &[&method_req, &bad_json, &tool_req]).await;
    assert_eq!(replies.len(), 3);

    let m_msg = replies[0]["error"]["message"].as_str().expect("method err");
    assert!(!m_msg.contains("secret-method-tok"));
    assert!(!m_msg.contains('\u{E0049}'));
    assert!(!m_msg.contains('\u{202E}'));
    assert!(!m_msg.contains('\x1B'));
    assert!(m_msg.len() < 600);

    assert_eq!(replies[1]["error"]["code"], -32700);
    let p_msg = replies[1]["error"]["message"].as_str().expect("parse err");
    assert!(!p_msg.contains("raw-parse-tok"));
    assert!(p_msg.len() < 200);

    assert_eq!(replies[2]["result"]["isError"], true);
    let t_msg = replies[2]["result"]["content"][0]["text"]
        .as_str()
        .expect("tool err");
    assert!(!t_msg.contains("secret-acct-tok"));
    assert!(!t_msg.contains("dXNlcjpwYXNz"));
    assert!(!t_msg.contains('\u{200B}'));
    assert!(!t_msg.contains('\u{E0049}'));
    assert!(!t_msg.contains('\u{202E}'));
    assert!(t_msg.len() < 600);
}

#[tokio::test]
async fn mcp_read_tools_reject_invalid_types_unknown_keys_and_unbounded_inputs() {
    let manager = empty_manager();
    let reqs = [
        // Non-object arguments on list_accounts must fail with -32602.
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_accounts","arguments":"bad"}}),
        // Unknown key on list_accounts and search_messages (additionalProperties: false).
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_accounts","arguments":{"extra":1}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_messages","arguments":{"account":"work","folder":"Sent"}}}),
        // Wrong-type optional filters and limit: 0 / -5 must fail before account resolution.
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search_messages","arguments":{"account":"work","unread_only":"true"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"search_messages","arguments":{"account":"work","limit":0}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"list_events","arguments":{"account":"work","start":20_261_208}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"list_tasks","arguments":{"account":"work","include_completed":"true"}}}),
        // uid: 0 must fail before account resolution.
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"read_message","arguments":{"account":"work","uid":0}}}),
        // Oversized thread_id, control-char thread_id, and oversized CardDAV query (30x XML amplification guard).
        json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"read_thread","arguments":{"account":"work","thread_id":"1".repeat(129)}}}),
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"read_thread","arguments":{"account":"work","thread_id":"CONV-1\r\n"}}}),
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"search_contacts","arguments":{"account":"work","query":"&".repeat(2_048)}}}),
    ];
    let raw_lines: Vec<String> = reqs.iter().map(ToString::to_string).collect();
    let line_slices: Vec<&str> = raw_lines.iter().map(String::as_str).collect();
    let replies = send_raw_mcp_lines(&manager, &line_slices).await;

    assert_eq!(replies.len(), 11);
    assert_eq!(replies[0]["error"]["code"], -32602);
    for (idx, reply) in replies.iter().enumerate().skip(1) {
        assert_eq!(reply["result"]["isError"], true, "case {idx}: {reply}");
        let msg = reply["result"]["content"][0]["text"]
            .as_str()
            .expect("error text");
        assert!(
            msg.contains("invalid argument"),
            "case {idx} should fail argument validation before account lookup, got: {msg}"
        );
    }
}

#[cfg(unix)]
#[test]
fn check_file_sizes_script_validates_max_lines_and_missing_trailing_newline() {
    use std::process::Command;

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = repo_root.join("scripts/check-file-sizes.sh");

    // 1. Rejects non-numeric / arithmetic-injection MAX_LINES before running.
    let bad_env = Command::new("/bin/bash")
        .arg(&script)
        .env("MAX_LINES", "BASH_VERSINFO[0]")
        .output()
        .expect("run check-file-sizes.sh");
    assert!(!bad_env.status.success());

    // 2. Counts a file missing a trailing newline accurately and fails when exceeding MAX_LINES.
    let temp = tempfile::tempdir().expect("tempdir");
    let scripts_dir = temp.path().join("scripts");
    let src_dir = temp.path().join("src");
    std::fs::create_dir_all(&scripts_dir).expect("mkdir scripts");
    std::fs::create_dir_all(&src_dir).expect("mkdir src");
    let copied = scripts_dir.join("check-file-sizes.sh");
    std::fs::copy(&script, &copied).expect("copy script");

    // 3 lines with NO trailing newline (wc -l would report 2).
    std::fs::write(src_dir.join("lib.rs"), "line1\nline2\nline3").expect("write lib.rs");
    let fail_out = Command::new("/bin/bash")
        .arg(&copied)
        .env("MAX_LINES", "2")
        .output()
        .expect("run copied script");
    assert!(
        !fail_out.status.success(),
        "3-line file without trailing newline must fail MAX_LINES=2"
    );

    // 3. Fails closed when src/ has zero .rs files.
    std::fs::remove_file(src_dir.join("lib.rs")).expect("remove lib.rs");
    let zero_out = Command::new("/bin/bash")
        .arg(&copied)
        .output()
        .expect("run on empty src");
    assert!(!zero_out.status.success(), "empty src/ must fail closed");
}

fn manager_with_padded_account(name_len: usize) -> AccountManager {
    AccountManager::new(AppConfig {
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
        http: folio_mcp::config::HttpConfig::default(),
        accounts: vec![ManualAccountConfig {
            id: "padded".into(),
            name: "x".repeat(name_len),
            email: Some("alex@example.com".into()),
            imap_host: None,
            imap_port: 993,
            imap_username: None,
            smtp_host: None,
            smtp_port: 465,
            smtp_username: None,
            caldav_url: None,
            caldav_username: None,
            carddav_url: None,
            carddav_username: None,
        }],
    })
}

#[tokio::test]
async fn mcp_batch_headroom_handles_escaped_request_ids_near_max_response_bytes() {
    let ctrl_id = "\u{0001}".repeat(256);
    let backslash_id = "\\".repeat(256);

    // Case 1: item 0 (~1,048,050 bytes) sits within 512 bytes of MAX_MCP_RESPONSE_BYTES;
    // item 1 uses a 256-byte control-char ID (1,538 bytes JSON-encoded).
    // Previously this overflowed MAX_MCP_RESPONSE_BYTES and aborted serve_io.
    let manager_tight = manager_with_padded_account(523_750);
    let tight_batch = json!([
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_accounts", "arguments": {}}},
        {"jsonrpc": "2.0", "id": ctrl_id, "method": "tools/list"}
    ])
    .to_string()
        + "\n";
    let mut out_tight = Vec::new();
    serve_io(
        &manager_tight,
        Cursor::new(tight_batch.into_bytes()),
        &mut out_tight,
    )
    .await
    .expect("serve_io must stay within MAX_MCP_RESPONSE_BYTES");
    assert!(
        out_tight.len() <= MAX_MCP_RESPONSE_BYTES,
        "wire line {} exceeded {MAX_MCP_RESPONSE_BYTES}",
        out_tight.len()
    );
    let tight_reply: Value =
        serde_json::from_slice(&out_tight).expect("valid bounded batch JSON line");
    let tight_arr = tight_reply.as_array().expect("batch array");
    assert_eq!(tight_arr.len(), 2);
    assert_eq!(tight_arr[0]["id"], 1);
    assert_eq!(tight_arr[0]["error"]["code"], -32603);
    assert_eq!(tight_arr[1]["id"], ctrl_id);
    assert!(tight_arr[1]["result"]["tools"].is_array());

    // Case 2: item 0 (~1,046,450 bytes) IS accepted, forcing item 1 (256-byte control-char ID)
    // into the fallback omission branch; the full wire line including '\n' must still fit.
    let manager_fit = manager_with_padded_account(522_950);
    let fit_batch = json!([
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_accounts", "arguments": {}}},
        {"jsonrpc": "2.0", "id": ctrl_id, "method": "tools/list"}
    ])
    .to_string()
        + "\n";
    let mut out_fit = Vec::new();
    serve_io(
        &manager_fit,
        Cursor::new(fit_batch.into_bytes()),
        &mut out_fit,
    )
    .await
    .expect("serve_io must accept item 0 and emit bounded fallback for escaped ID");
    assert!(out_fit.len() <= MAX_MCP_RESPONSE_BYTES);
    let fit_reply: Value = serde_json::from_slice(&out_fit).expect("valid bounded batch JSON");
    let fit_arr = fit_reply.as_array().expect("batch array");
    assert_eq!(fit_arr.len(), 2);
    assert_eq!(fit_arr[0]["result"]["isError"], false);
    assert_eq!(fit_arr[1]["id"], ctrl_id);
    assert_eq!(fit_arr[1]["error"]["code"], -32603);

    // Case 3: full 16-item batch where item 0 (~1,014,950 bytes) is accepted and all 15 trailing
    // items use worst-case escaped IDs (control chars and backslashes) hitting fallback.
    let manager_16 = manager_with_padded_account(507_200);
    let mut batch_16 = vec![
        json!({"jsonrpc": "2.0", "id": 0, "method": "tools/call", "params": {"name": "list_accounts", "arguments": {}}}),
    ];
    for idx in 1..16 {
        let escaped_id = if idx % 2 == 0 {
            &backslash_id
        } else {
            &ctrl_id
        };
        batch_16.push(json!({
            "jsonrpc": "2.0",
            "id": escaped_id,
            "method": "tools/call",
            "params": {"name": "list_accounts", "arguments": {}}
        }));
    }
    let batch_16_line = Value::Array(batch_16).to_string() + "\n";
    let mut out_16 = Vec::new();
    serve_io(
        &manager_16,
        Cursor::new(batch_16_line.into_bytes()),
        &mut out_16,
    )
    .await
    .expect("16-item batch with 15 escaped ID fallbacks must fit within MAX_MCP_RESPONSE_BYTES");
    assert!(out_16.len() <= MAX_MCP_RESPONSE_BYTES);
    let reply_16: Value = serde_json::from_slice(&out_16).expect("valid 16-item batch JSON");
    let arr_16 = reply_16.as_array().expect("batch array");
    assert_eq!(arr_16.len(), 16);
    assert_eq!(arr_16[0]["result"]["isError"], false);
    for (idx, item) in arr_16.iter().enumerate().skip(1) {
        let expected_id = if idx % 2 == 0 {
            &backslash_id
        } else {
            &ctrl_id
        };
        assert_eq!(item["id"], *expected_id, "case {idx}");
        assert_eq!(item["error"]["code"], -32603, "case {idx}");
    }
}
