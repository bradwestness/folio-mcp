//! CardDAV client (`PROPFIND` addressbook discovery + `addressbook-query` `REPORT`).

pub mod vcard;
pub mod write;

use crate::carddav::vcard::parse_vcards;
use crate::error::{FolioError, Result};
use crate::model::{ContactRecord, HttpEndpoint};
use crate::webdav::{DavResponse, build_http_client, resolve_href, send_dav_xml, xml_escape};

const PROPFIND_PRINCIPAL_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
  <d:prop>
    <d:current-user-principal/>
    <card:addressbook-home-set/>
    <d:displayname/>
    <d:resourcetype/>
  </d:prop>
</d:propfind>"#;

const PROPFIND_HOME_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
  <d:prop>
    <d:displayname/>
    <d:resourcetype/>
  </d:prop>
</d:propfind>"#;

const REPORT_ALL_CONTACTS_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<card:addressbook-query xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
  <d:prop>
    <d:getetag/>
    <card:address-data/>
  </d:prop>
</card:addressbook-query>"#;

const PROPFIND_CONTACT_HREFS_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:">
  <d:prop>
    <d:getetag/>
    <d:resourcetype/>
  </d:prop>
</d:propfind>"#;

const MULTIGET_BATCH_SIZE: usize = 100;
const MAX_FALLBACK_CONTACTS: usize = 500;

/// Searches contacts across discovered CardDAV addressbooks.
pub async fn search_contacts(
    endpoint: &HttpEndpoint,
    query: Option<&str>,
    limit: usize,
    max_note_chars: usize,
) -> Result<Vec<ContactRecord>> {
    let client = build_http_client()?;
    let books = discover_addressbooks(&client, endpoint).await?;
    let trimmed_query = query.map(str::trim).filter(|s| !s.is_empty());

    let mut contacts = Vec::new();
    for book_url in books {
        let fetched =
            fetch_book_contacts(&client, endpoint, &book_url, trimmed_query, max_note_chars)
                .await?;
        for contact in fetched {
            if matches_contact_query(&contact, trimmed_query) {
                contacts.push(contact);
            }
        }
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
    let target = contact_id.trim();
    if target.is_empty() {
        return Err(FolioError::InvalidArgument(
            "contact_id must not be empty".into(),
        ));
    }

    let client = build_http_client()?;
    let books = discover_addressbooks(&client, endpoint).await?;
    for book_url in books {
        let contacts =
            fetch_book_contacts(&client, endpoint, &book_url, None, max_note_chars).await?;
        if let Some(found) = contacts.into_iter().find(|c| {
            c.id.eq_ignore_ascii_case(target)
                || c.emails.iter().any(|e| e.eq_ignore_ascii_case(target))
        }) {
            return Ok(found);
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
    query: Option<&str>,
    max_note_chars: usize,
) -> Result<Vec<ContactRecord>> {
    let report_xml = query.map_or_else(
        || REPORT_ALL_CONTACTS_XML.to_string(),
        build_filtered_addressbook_query,
    );

    // Try addressbook-query REPORT first (Nextcloud/Fastmail/Radicale), then fall back to
    // unfiltered addressbook-query and finally RFC 6352 PROPFIND + addressbook-multiget
    // (required by Google CardDAV, which rejects addressbook-query with HTTP 400).
    let responses = match send_dav_xml(client, endpoint, book_url, "REPORT", "1", &report_xml).await
    {
        Ok(res) => res,
        Err(_) => {
            if query.is_some()
                && let Ok(res) = send_dav_xml(
                    client,
                    endpoint,
                    book_url,
                    "REPORT",
                    "1",
                    REPORT_ALL_CONTACTS_XML,
                )
                .await
            {
                res
            } else {
                fetch_via_propfind_multiget(client, endpoint, book_url).await?
            }
        }
    };

    let mut contacts = Vec::new();
    for resp in responses {
        if let Some(vcard_data) = resp.address_data {
            let fallback_id = resolve_href(book_url, &resp.href).unwrap_or(resp.href);
            contacts.extend(parse_vcards(&vcard_data, &fallback_id, max_note_chars));
        }
    }
    Ok(contacts)
}

async fn fetch_via_propfind_multiget(
    client: &reqwest::Client,
    endpoint: &HttpEndpoint,
    book_url: &str,
) -> Result<Vec<DavResponse>> {
    let listing = send_dav_xml(
        client,
        endpoint,
        book_url,
        "PROPFIND",
        "1",
        PROPFIND_CONTACT_HREFS_XML,
    )
    .await?;

    let book_trimmed = book_url.trim_end_matches('/');
    let hrefs: Vec<String> = listing
        .into_iter()
        .filter(|r| !r.href.is_empty() && !r.resource_types.iter().any(|t| t == "collection"))
        .filter(|r| {
            resolve_href(book_url, &r.href)
                .map_or(true, |u| u.trim_end_matches('/') != book_trimmed)
        })
        .map(|r| r.href)
        .take(MAX_FALLBACK_CONTACTS)
        .collect();

    if hrefs.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    for chunk in hrefs.chunks(MULTIGET_BATCH_SIZE) {
        let mut body = String::from(
            r#"<?xml version="1.0" encoding="utf-8"?>
<card:addressbook-multiget xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
  <d:prop>
    <d:getetag/>
    <card:address-data/>
  </d:prop>
"#,
        );
        for href in chunk {
            body.push_str("  <d:href>");
            body.push_str(&xml_escape(href));
            body.push_str("</d:href>\n");
        }
        body.push_str("</card:addressbook-multiget>");

        let batch = send_dav_xml(client, endpoint, book_url, "REPORT", "1", &body).await?;
        out.extend(batch);
    }
    Ok(out)
}

pub(crate) async fn discover_addressbooks(
    client: &reqwest::Client,
    endpoint: &HttpEndpoint,
) -> Result<Vec<String>> {
    let initial = send_dav_xml(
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

    let home_url = discover_addressbook_home(client, endpoint, &initial).await?;
    let home_entries = send_dav_xml(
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
        let resp = send_dav_xml(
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

fn extract_addressbooks(base_url: &str, responses: &[DavResponse]) -> Vec<String> {
    responses
        .iter()
        .filter(|r| r.resource_types.iter().any(|t| t == "addressbook"))
        .filter_map(|r| resolve_href(base_url, &r.href).ok())
        .collect()
}

fn build_filtered_addressbook_query(query: &str) -> String {
    let escaped = xml_escape(query);
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<card:addressbook-query xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
  <d:prop>
    <d:getetag/>
    <card:address-data/>
  </d:prop>
  <card:filter test="anyof">
    <card:prop-filter name="FN">
      <card:text-match collation="i;unicode-casemap" match-type="contains">{escaped}</card:text-match>
    </card:prop-filter>
    <card:prop-filter name="EMAIL">
      <card:text-match collation="i;unicode-casemap" match-type="contains">{escaped}</card:text-match>
    </card:prop-filter>
    <card:prop-filter name="ORG">
      <card:text-match collation="i;unicode-casemap" match-type="contains">{escaped}</card:text-match>
    </card:prop-filter>
  </card:filter>
</card:addressbook-query>"#
    )
}

fn matches_contact_query(contact: &ContactRecord, query: Option<&str>) -> bool {
    let Some(q) = query else {
        return true;
    };
    let needle = q.to_lowercase();
    contact.full_name.to_lowercase().contains(&needle)
        || contact
            .emails
            .iter()
            .any(|e| e.to_lowercase().contains(&needle))
        || contact
            .phones
            .iter()
            .any(|p| p.to_lowercase().contains(&needle))
        || contact
            .organization
            .as_deref()
            .is_some_and(|o| o.to_lowercase().contains(&needle))
        || contact
            .title
            .as_deref()
            .is_some_and(|t| t.to_lowercase().contains(&needle))
}
