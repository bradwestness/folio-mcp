//! CardDAV XML query builders, addressbook/href extraction, and contact matching helpers.

use std::collections::HashSet;

use crate::model::ContactRecord;
use crate::webdav::{DavResponse, MAX_HREF_BYTES, resolve_href, xml_escape};

pub(crate) const PROPFIND_PRINCIPAL_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
  <d:prop>
    <d:current-user-principal/>
    <card:addressbook-home-set/>
    <d:displayname/>
    <d:resourcetype/>
  </d:prop>
</d:propfind>"#;

pub(crate) const PROPFIND_HOME_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
  <d:prop>
    <d:displayname/>
    <d:resourcetype/>
  </d:prop>
</d:propfind>"#;

pub(crate) const REPORT_ALL_CONTACTS_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<card:addressbook-query xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
  <d:prop>
    <d:getetag/>
    <card:address-data/>
  </d:prop>
  <card:filter/>
</card:addressbook-query>"#;

pub(crate) const PROPFIND_CONTACT_HREFS_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:">
  <d:prop>
    <d:getetag/>
    <d:resourcetype/>
  </d:prop>
</d:propfind>"#;

pub(crate) const MAX_FALLBACK_CONTACTS: usize = 500;
pub(crate) const MAX_ADDRESSBOOKS: usize = 32;

/// Extracts, validates (same-origin), deduplicates, and caps discovered addressbook URLs.
pub(crate) fn extract_addressbooks(base_url: &str, responses: &[DavResponse]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for r in responses {
        if out.len() >= MAX_ADDRESSBOOKS {
            break;
        }
        if !r.resource_types.iter().any(|t| t == "addressbook") {
            continue;
        }
        if let Ok(resolved) = resolve_href(base_url, &r.href)
            && seen.insert(resolved.clone())
        {
            out.push(resolved);
        }
    }
    out
}

/// Validates (fail-closed same-origin), deduplicates, and bounds contact hrefs from a `PROPFIND`
/// listing for subsequent `addressbook-multiget` batching.
pub(crate) fn collect_valid_contact_hrefs(
    book_url: &str,
    listing: Vec<DavResponse>,
) -> Vec<String> {
    let book_trimmed = book_url.trim_end_matches('/');
    let mut seen = HashSet::new();
    let mut hrefs = Vec::new();
    for r in listing {
        if hrefs.len() >= MAX_FALLBACK_CONTACTS {
            break;
        }
        if r.href.is_empty()
            || r.href.len() > MAX_HREF_BYTES
            || r.resource_types.iter().any(|t| t == "collection")
        {
            continue;
        }
        let Ok(resolved) = resolve_href(book_url, &r.href) else {
            continue;
        };
        if resolved.trim_end_matches('/') == book_trimmed || !seen.insert(resolved) {
            continue;
        }
        hrefs.push(r.href);
    }
    hrefs
}

/// Builds an RFC 6352 `addressbook-multiget` XML request body for a batch of validated hrefs.
pub(crate) fn build_multiget_xml(hrefs: &[String]) -> String {
    let mut body = String::from(
        r#"<?xml version="1.0" encoding="utf-8"?>
<card:addressbook-multiget xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
  <d:prop>
    <d:getetag/>
    <card:address-data/>
  </d:prop>
"#,
    );
    for href in hrefs {
        body.push_str("  <d:href>");
        body.push_str(&xml_escape(href));
        body.push_str("</d:href>\n");
    }
    body.push_str("</card:addressbook-multiget>");
    body
}

/// Builds an RFC 6352 `addressbook-query` matching `FN`, `N`, `EMAIL`, `TEL`, `ORG`, or `TITLE`.
pub(crate) fn build_filtered_addressbook_query(query: &str) -> String {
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
    <card:prop-filter name="N">
      <card:text-match collation="i;unicode-casemap" match-type="contains">{escaped}</card:text-match>
    </card:prop-filter>
    <card:prop-filter name="EMAIL">
      <card:text-match collation="i;unicode-casemap" match-type="contains">{escaped}</card:text-match>
    </card:prop-filter>
    <card:prop-filter name="TEL">
      <card:text-match collation="i;unicode-casemap" match-type="contains">{escaped}</card:text-match>
    </card:prop-filter>
    <card:prop-filter name="ORG">
      <card:text-match collation="i;unicode-casemap" match-type="contains">{escaped}</card:text-match>
    </card:prop-filter>
    <card:prop-filter name="TITLE">
      <card:text-match collation="i;unicode-casemap" match-type="contains">{escaped}</card:text-match>
    </card:prop-filter>
  </card:filter>
</card:addressbook-query>"#
    )
}

pub(crate) fn matches_contact_id(contact: &ContactRecord, target: &str) -> bool {
    contact.id.eq_ignore_ascii_case(target)
        || contact
            .emails
            .iter()
            .any(|e| e.eq_ignore_ascii_case(target))
}

pub(crate) fn matches_contact_query(contact: &ContactRecord, query: Option<&str>) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_valid_contact_hrefs_fails_closed_on_cross_origin_and_oversized_hrefs() {
        let book_url = "https://dav.example.com/books/default/";
        let listing = vec![
            DavResponse {
                href: "/books/default/".into(),
                ..DavResponse::default()
            },
            DavResponse {
                href: "/books/default/a.vcf".into(),
                ..DavResponse::default()
            },
            DavResponse {
                href: "/books/default/a.vcf".into(),
                ..DavResponse::default()
            },
            DavResponse {
                href: "http://169.254.169.254/latest/meta-data/".into(),
                ..DavResponse::default()
            },
            DavResponse {
                href: "https://user:pass@dav.example.com/books/default/b.vcf".into(),
                ..DavResponse::default()
            },
            DavResponse {
                href: "file:///etc/passwd".into(),
                ..DavResponse::default()
            },
            DavResponse {
                href: format!("/books/default/{}", "x".repeat(MAX_HREF_BYTES + 1)),
                ..DavResponse::default()
            },
        ];
        assert_eq!(
            collect_valid_contact_hrefs(book_url, listing),
            vec!["/books/default/a.vcf"]
        );
    }

    #[test]
    fn extract_addressbooks_caps_and_deduplicates() {
        let mut responses = Vec::new();
        for i in 0..50 {
            responses.push(DavResponse {
                href: format!("/books/b{i}/"),
                resource_types: vec!["collection".into(), "addressbook".into()],
                ..DavResponse::default()
            });
            responses.push(DavResponse {
                href: format!("/books/b{i}/"),
                resource_types: vec!["addressbook".into()],
                ..DavResponse::default()
            });
        }
        let books = extract_addressbooks("https://dav.example.com/books/", &responses);
        assert_eq!(books.len(), MAX_ADDRESSBOOKS);
    }

    #[test]
    fn filtered_and_all_addressbook_queries_conform_to_rfc6352() {
        assert!(REPORT_ALL_CONTACTS_XML.contains("<card:filter/>"));
        let filtered = build_filtered_addressbook_query("555-0100");
        for prop in ["FN", "N", "EMAIL", "TEL", "ORG", "TITLE"] {
            assert!(
                filtered.contains(&format!(r#"<card:prop-filter name="{prop}">"#)),
                "missing prop-filter for {prop}"
            );
        }
    }
}
