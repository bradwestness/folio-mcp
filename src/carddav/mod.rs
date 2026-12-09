//! CardDAV client (`PROPFIND` addressbook discovery + `addressbook-query` `REPORT`).

mod budget;
pub(crate) mod query;
pub mod vcard;
pub mod write;

use self::budget::CardDavBudget;
use self::query::{
    PROPFIND_CONTACT_HREFS_XML, PROPFIND_HOME_XML, PROPFIND_PRINCIPAL_XML, REPORT_ALL_CONTACTS_XML,
    build_filtered_addressbook_query, build_multiget_xml, collect_valid_contact_hrefs,
    extract_addressbooks, matches_contact_id, matches_contact_query,
};
use crate::carddav::vcard::parse_vcards;
use crate::error::{FolioError, Result};
use crate::model::{ContactRecord, HttpEndpoint};
use crate::webdav::{DavResponse, DavXmlOutcome, build_http_client, resolve_href};

const MULTIGET_BATCH_SIZE: usize = 100;
const MAX_COLLECTED_CONTACTS: usize = 2_000;

#[derive(Clone, Copy)]
enum BookFetchTarget<'a> {
    Search {
        query: Option<&'a str>,
        max_contacts: usize,
    },
    FindExact {
        target: &'a str,
    },
}

/// Searches contacts across discovered CardDAV addressbooks.
pub async fn search_contacts(
    endpoint: &HttpEndpoint,
    query: Option<&str>,
    limit: usize,
    max_note_chars: usize,
) -> Result<Vec<ContactRecord>> {
    let mut budget = CardDavBudget::default_session();
    search_contacts_with_budget(endpoint, query, limit, max_note_chars, &mut budget).await
}

async fn search_contacts_with_budget(
    endpoint: &HttpEndpoint,
    query: Option<&str>,
    limit: usize,
    max_note_chars: usize,
    budget: &mut CardDavBudget,
) -> Result<Vec<ContactRecord>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let client = build_http_client()?;
    let books = discover_addressbooks_with_budget(&client, endpoint, budget).await?;
    let trimmed_query = query.map(str::trim).filter(|s| !s.is_empty());

    let mut contacts = Vec::new();
    for book_url in books {
        let remaining = MAX_COLLECTED_CONTACTS.saturating_sub(contacts.len());
        if remaining == 0 {
            break;
        }
        let fetched = fetch_book_contacts(
            &client,
            endpoint,
            &book_url,
            BookFetchTarget::Search {
                query: trimmed_query,
                max_contacts: remaining,
            },
            max_note_chars,
            budget,
        )
        .await?;
        contacts.extend(fetched);
    }

    contacts.sort_by_key(|a| a.full_name.to_lowercase());
    contacts.truncate(limit);
    Ok(contacts)
}

/// Looks up a single contact by `UID`, resource ID, or exact email address.
pub async fn get_contact(
    endpoint: &HttpEndpoint,
    contact_id: &str,
    max_note_chars: usize,
) -> Result<ContactRecord> {
    let mut budget = CardDavBudget::default_session();
    get_contact_with_budget(endpoint, contact_id, max_note_chars, &mut budget).await
}

async fn get_contact_with_budget(
    endpoint: &HttpEndpoint,
    contact_id: &str,
    max_note_chars: usize,
    budget: &mut CardDavBudget,
) -> Result<ContactRecord> {
    let target = contact_id.trim();
    if target.is_empty() {
        return Err(FolioError::InvalidArgument(
            "contact_id must not be empty".into(),
        ));
    }

    let client = build_http_client()?;
    let books = discover_addressbooks_with_budget(&client, endpoint, budget).await?;
    for book_url in books {
        let found = fetch_book_contacts(
            &client,
            endpoint,
            &book_url,
            BookFetchTarget::FindExact { target },
            max_note_chars,
            budget,
        )
        .await?;
        if let Some(contact) = found.into_iter().next() {
            return Ok(contact);
        }
    }

    Err(FolioError::InvalidArgument(format!(
        "contact '{contact_id}' not found"
    )))
}

async fn fetch_book_contacts(
    client: &reqwest::Client,
    endpoint: &HttpEndpoint,
    book_url: &str,
    target: BookFetchTarget<'_>,
    max_note_chars: usize,
    budget: &mut CardDavBudget,
) -> Result<Vec<ContactRecord>> {
    let query = match target {
        BookFetchTarget::Search { query, .. } => query,
        BookFetchTarget::FindExact { .. } => None,
    };
    let report_xml = query.map_or_else(
        || REPORT_ALL_CONTACTS_XML.to_string(),
        build_filtered_addressbook_query,
    );

    // Try addressbook-query REPORT first (Nextcloud/Fastmail/Radicale), then fall back only
    // when the server explicitly rejects the query/method (400/405/415/422/501) to unfiltered
    // addressbook-query and finally RFC 6352 PROPFIND + addressbook-multiget (Google CardDAV).
    match budget
        .send_dav_xml(client, endpoint, book_url, "REPORT", "1", &report_xml)
        .await?
    {
        DavXmlOutcome::Ok { responses, .. } => {
            let mut out = Vec::new();
            parse_response_batch(book_url, responses, target, max_note_chars, &mut out);
            return Ok(out);
        }
        DavXmlOutcome::HttpError { status, error } if !is_report_fallback_status(status) => {
            return Err(error);
        }
        DavXmlOutcome::HttpError { .. } => {}
    }

    if query.is_some() {
        match budget
            .send_dav_xml(
                client,
                endpoint,
                book_url,
                "REPORT",
                "1",
                REPORT_ALL_CONTACTS_XML,
            )
            .await?
        {
            DavXmlOutcome::Ok { responses, .. } => {
                let mut out = Vec::new();
                parse_response_batch(book_url, responses, target, max_note_chars, &mut out);
                return Ok(out);
            }
            DavXmlOutcome::HttpError { status, error } if !is_report_fallback_status(status) => {
                return Err(error);
            }
            DavXmlOutcome::HttpError { .. } => {}
        }
    }

    fetch_via_propfind_multiget(client, endpoint, book_url, target, max_note_chars, budget).await
}

fn is_report_fallback_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 400 | 405 | 415 | 422 | 501)
}

async fn fetch_via_propfind_multiget(
    client: &reqwest::Client,
    endpoint: &HttpEndpoint,
    book_url: &str,
    target: BookFetchTarget<'_>,
    max_note_chars: usize,
    budget: &mut CardDavBudget,
) -> Result<Vec<ContactRecord>> {
    let listing = budget
        .send_dav_xml_ok(
            client,
            endpoint,
            book_url,
            "PROPFIND",
            "1",
            PROPFIND_CONTACT_HREFS_XML,
        )
        .await?;

    let hrefs = collect_valid_contact_hrefs(book_url, listing);
    if hrefs.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    for chunk in hrefs.chunks(MULTIGET_BATCH_SIZE) {
        let body = build_multiget_xml(chunk);
        let responses = budget
            .send_dav_xml_ok(client, endpoint, book_url, "REPORT", "0", &body)
            .await?;
        if parse_response_batch(book_url, responses, target, max_note_chars, &mut out) {
            break;
        }
    }
    Ok(out)
}

/// Parses a batch of `DavResponse`s into `out`, returning `true` when the fetch target is satisfied.
fn parse_response_batch(
    book_url: &str,
    responses: Vec<DavResponse>,
    target: BookFetchTarget<'_>,
    max_note_chars: usize,
    out: &mut Vec<ContactRecord>,
) -> bool {
    for resp in responses {
        let Some(vcard_data) = resp.address_data else {
            continue;
        };
        let fallback_id = resolve_href(book_url, &resp.href).ok().unwrap_or_default();
        for contact in parse_vcards(&vcard_data, &fallback_id, max_note_chars) {
            match target {
                BookFetchTarget::Search {
                    query,
                    max_contacts,
                } => {
                    if matches_contact_query(&contact, query) {
                        out.push(contact);
                        if out.len() >= max_contacts {
                            return true;
                        }
                    }
                }
                BookFetchTarget::FindExact { target } => {
                    if matches_contact_id(&contact, target) {
                        out.push(contact);
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub(crate) async fn discover_addressbooks(
    client: &reqwest::Client,
    endpoint: &HttpEndpoint,
) -> Result<Vec<String>> {
    let mut budget = CardDavBudget::default_session();
    discover_addressbooks_with_budget(client, endpoint, &mut budget).await
}

async fn discover_addressbooks_with_budget(
    client: &reqwest::Client,
    endpoint: &HttpEndpoint,
    budget: &mut CardDavBudget,
) -> Result<Vec<String>> {
    let initial = budget
        .send_dav_xml_ok(
            client,
            endpoint,
            &endpoint.base_url,
            "PROPFIND",
            "0",
            PROPFIND_PRINCIPAL_XML,
        )
        .await?;

    let direct = extract_addressbooks(&endpoint.base_url, &initial);
    if !direct.is_empty() {
        return Ok(direct);
    }

    let home_url = discover_addressbook_home(client, endpoint, &initial, budget).await?;
    let home_entries = budget
        .send_dav_xml_ok(
            client,
            endpoint,
            &home_url,
            "PROPFIND",
            "1",
            PROPFIND_HOME_XML,
        )
        .await?;

    let books = extract_addressbooks(&home_url, &home_entries);
    if books.is_empty() {
        Ok(vec![home_url])
    } else {
        Ok(books)
    }
}

async fn discover_addressbook_home(
    client: &reqwest::Client,
    endpoint: &HttpEndpoint,
    initial: &[DavResponse],
    budget: &mut CardDavBudget,
) -> Result<String> {
    if let Some(home) = initial
        .iter()
        .find_map(|r| r.addressbook_home_set.as_deref())
    {
        return resolve_href(&endpoint.base_url, home);
    }

    if let Some(principal) = initial
        .iter()
        .find_map(|r| r.current_user_principal.as_deref())
    {
        let principal_url = resolve_href(&endpoint.base_url, principal)?;
        let resp = budget
            .send_dav_xml_ok(
                client,
                endpoint,
                &principal_url,
                "PROPFIND",
                "0",
                PROPFIND_PRINCIPAL_XML,
            )
            .await?;
        if let Some(home) = resp.iter().find_map(|r| r.addressbook_home_set.as_deref()) {
            return resolve_href(&principal_url, home);
        }
    }

    Ok(endpoint.base_url.clone())
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::model::AuthMethod;
    use crate::sanitize::SecretString;

    fn test_endpoint(base_url: String) -> HttpEndpoint {
        HttpEndpoint {
            base_url,
            auth: AuthMethod::OAuth2Bearer {
                username: "tester@example.com".into(),
                access_token: SecretString::new("test-token"),
            },
        }
    }

    #[tokio::test]
    async fn cumulative_budget_caps_multi_book_and_propfind_multiget_bytes_and_requests() {
        let server = MockServer::start().await;

        let home_propfind = r#"<?xml version="1.0" encoding="utf-8"?>
        <D:multistatus xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
          <D:response>
            <D:href>/books/b1/</D:href>
            <D:propstat><D:prop><D:resourcetype><D:collection/><CARD:addressbook/></D:resourcetype></D:prop></D:propstat>
          </D:response>
          <D:response>
            <D:href>/books/b2/</D:href>
            <D:propstat><D:prop><D:resourcetype><D:collection/><CARD:addressbook/></D:resourcetype></D:prop></D:propstat>
          </D:response>
        </D:multistatus>"#;

        let padded_propfind_d1 = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
            <D:multistatus xmlns:D="DAV:">
              <!-- {} -->
              <D:response>
                <D:href>/books/b1/c1.vcf</D:href>
                <D:propstat><D:prop><D:getetag>"1"</D:getetag></D:prop></D:propstat>
              </D:response>
            </D:multistatus>"#,
            "p".repeat(600)
        );

        let multiget_body = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
            <D:multistatus xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
              <!-- {} -->
              <D:response>
                <D:href>/books/b1/c1.vcf</D:href>
                <D:propstat><D:prop><CARD:address-data>BEGIN:VCARD
UID:c1
FN:Book One
END:VCARD</CARD:address-data></D:prop></D:propstat>
              </D:response>
            </D:multistatus>"#,
            "m".repeat(600)
        );

        let book2_report = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
            <D:multistatus xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
              <!-- {} -->
              <D:response>
                <D:href>/books/b2/c2.vcf</D:href>
                <D:propstat><D:prop><CARD:address-data>BEGIN:VCARD
UID:c2
FN:Book Two
END:VCARD</CARD:address-data></D:prop></D:propstat>
              </D:response>
            </D:multistatus>"#,
            "b".repeat(600)
        );

        Mock::given(method("PROPFIND"))
            .and(path("/books/"))
            .respond_with(ResponseTemplate::new(207).set_body_string(home_propfind))
            .mount(&server)
            .await;
        Mock::given(method("REPORT"))
            .and(path("/books/b1/"))
            .and(body_string_contains("addressbook-query"))
            .respond_with(ResponseTemplate::new(400))
            .mount(&server)
            .await;
        Mock::given(method("PROPFIND"))
            .and(path("/books/b1/"))
            .and(header("Depth", "1"))
            .respond_with(ResponseTemplate::new(207).set_body_string(padded_propfind_d1))
            .mount(&server)
            .await;
        Mock::given(method("REPORT"))
            .and(path("/books/b1/"))
            .and(body_string_contains("addressbook-multiget"))
            .respond_with(ResponseTemplate::new(207).set_body_string(multiget_body))
            .mount(&server)
            .await;
        Mock::given(method("REPORT"))
            .and(path("/books/b2/"))
            .respond_with(ResponseTemplate::new(207).set_body_string(book2_report))
            .mount(&server)
            .await;

        let ep = test_endpoint(format!("{}/books/", server.uri()));

        // Shared budget across PROPFIND Depth 1 (~800B) + multiget (~950B) rejects when capped at 1,800B.
        let mut tight_bytes = CardDavBudget::new(1_800, 32);
        let err = search_contacts_with_budget(&ep, None, 10, 256, &mut tight_bytes)
            .await
            .expect_err("PROPFIND + multiget must share byte budget");
        assert!(err.to_string().contains("byte limit"), "{err}");

        // Shared budget across book 1 + book 2 rejects on book 2 when capped at 2,600B.
        let mut cross_book = CardDavBudget::new(2_600, 32);
        let err = get_contact_with_budget(&ep, "absent@example.com", 256, &mut cross_book)
            .await
            .expect_err("cumulative multi-book byte budget must reject book 2");
        assert!(err.to_string().contains("byte limit"), "{err}");

        // Request ceiling rejects before exhausting fallback loops.
        let mut tight_reqs = CardDavBudget::new(100_000, 3);
        let err = search_contacts_with_budget(&ep, None, 10, 256, &mut tight_reqs)
            .await
            .expect_err("request limit must reject");
        assert!(err.to_string().contains("request limit"), "{err}");

        // Generous budget succeeds across both books.
        let mut ok_budget = CardDavBudget::new(100_000, 32);
        let found = search_contacts_with_budget(&ep, None, 10, 256, &mut ok_budget)
            .await
            .expect("within budget");
        assert_eq!(found.len(), 2);
    }
}
