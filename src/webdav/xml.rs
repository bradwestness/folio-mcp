//! WebDAV XML `<multistatus>` parsing and escaping helpers.

use quick_xml::Reader;
use quick_xml::events::Event;

use crate::error::{FolioError, Result};
use crate::model::AuthMethod;

/// A single `<response>` element extracted from a WebDAV `<multistatus>` document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DavResponse {
    /// Resource href as returned by the server.
    pub href: String,
    /// `<displayname>` text if present.
    pub display_name: Option<String>,
    /// `<calendar-description>` or `<addressbook-description>` if present.
    pub description: Option<String>,
    /// Local element names inside `<resourcetype>` (e.g. `collection`, `calendar`, `addressbook`).
    pub resource_types: Vec<String>,
    /// Supported calendar components (`VEVENT`, `VTODO`, etc.) from `<comp name="..."/>`.
    pub supported_components: Vec<String>,
    /// `<calendar-data>` payload (iCalendar text) if present.
    pub calendar_data: Option<String>,
    /// `<address-data>` payload (vCard text) if present.
    pub address_data: Option<String>,
    /// `<current-user-principal><href>` if present.
    pub current_user_principal: Option<String>,
    /// `<calendar-home-set><href>` if present.
    pub calendar_home_set: Option<String>,
    /// `<addressbook-home-set><href>` if present.
    pub addressbook_home_set: Option<String>,
}

/// Escapes special characters for safe interpolation inside XML text nodes or attributes.
#[must_use]
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

const MAX_XML_DEPTH: usize = 64;
const MAX_DAV_RESPONSES: usize = 4_096;
const MAX_RESOURCE_TYPES: usize = 32;
const MAX_SUPPORTED_COMPONENTS: usize = 32;

/// Parses a WebDAV `<multistatus>` XML document into a list of [`DavResponse`] records.
pub fn parse_multistatus(xml: &str) -> Result<Vec<DavResponse>> {
    parse_multistatus_with(xml, |err| {
        crate::sanitize::sanitize_single_line(&err.to_string(), 240)
    })
}

/// Parses a WebDAV `<multistatus>` XML document and redacts any reflected active credentials,
/// auth headers, control/invisible characters, or oversized tag names in XML parse errors.
pub(crate) fn parse_multistatus_for_auth(xml: &str, auth: &AuthMethod) -> Result<Vec<DavResponse>> {
    parse_multistatus_with(xml, |err| super::redact_parse_error(&err.to_string(), auth))
}

fn parse_multistatus_with(
    xml: &str,
    format_err: impl FnOnce(&quick_xml::Error) -> String,
) -> Result<Vec<DavResponse>> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut responses = Vec::new();
    let mut current: Option<DavResponse> = None;
    let mut response_depth: Option<usize> = None;
    let mut supported_comp_set_depth = 0usize;
    let mut path: Vec<String> = Vec::new();
    let mut text_acc = String::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                if path.len() >= MAX_XML_DEPTH {
                    return Err(FolioError::Parse(format!(
                        "WebDAV XML nesting depth exceeded limit of {MAX_XML_DEPTH}"
                    )));
                }
                let name = local_name(e.name().as_ref());
                if name == "response" && current.is_none() && responses.len() < MAX_DAV_RESPONSES {
                    current = Some(DavResponse::default());
                    response_depth = Some(path.len() + 1);
                } else if let Some(ref mut cur) = current {
                    record_tag_meta(cur, &path, supported_comp_set_depth > 0, &name, &e);
                }
                if name == "supported-calendar-component-set" {
                    supported_comp_set_depth += 1;
                }
                path.push(name);
                text_acc.clear();
            }
            Ok(Event::Empty(e)) => {
                if path.len() >= MAX_XML_DEPTH {
                    return Err(FolioError::Parse(format!(
                        "WebDAV XML nesting depth exceeded limit of {MAX_XML_DEPTH}"
                    )));
                }
                let name = local_name(e.name().as_ref());
                if let Some(ref mut cur) = current {
                    record_tag_meta(cur, &path, supported_comp_set_depth > 0, &name, &e);
                }
            }
            Ok(Event::DocType(_)) => {
                return Err(FolioError::Parse(
                    "WebDAV XML DOCTYPE declarations are not permitted".into(),
                ));
            }
            Ok(Event::Text(e)) => {
                if current.is_some() && captures_element_text(&path) {
                    text_acc.push_str(&e.into_inner());
                }
            }
            Ok(Event::GeneralRef(e)) => {
                if current.is_some() && captures_element_text(&path) {
                    append_general_ref(&mut text_acc, &e);
                }
            }
            Ok(Event::CData(e)) => {
                if current.is_some() && captures_element_text(&path) {
                    text_acc.push_str(&e.into_inner());
                }
            }
            Ok(Event::End(_)) => {
                if let Some(ref mut cur) = current {
                    apply_element_text(cur, &path, &text_acc);
                }
                if response_depth == Some(path.len()) {
                    response_depth = None;
                    if let Some(finished) = current.take() {
                        responses.push(finished);
                    }
                }
                if let Some(popped) = path.pop()
                    && popped == "supported-calendar-component-set"
                {
                    supported_comp_set_depth = supported_comp_set_depth.saturating_sub(1);
                }
                text_acc.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                let detail = format_err(&err);
                return Err(FolioError::Parse(format!(
                    "malformed WebDAV XML response: {detail}"
                )));
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(responses)
}

fn append_general_ref(out: &mut String, entity: &quick_xml::events::BytesRef<'_>) {
    if let Ok(Some(ch)) = entity.resolve_char_ref() {
        out.push(ch);
    } else if let Some(resolved) = quick_xml::escape::resolve_xml_entity(entity.as_ref()) {
        out.push_str(resolved);
    } else {
        out.push('&');
        out.push_str(entity.as_ref());
        out.push(';');
    }
}

fn captures_element_text(path: &[String]) -> bool {
    matches!(
        path.last().map(String::as_str),
        Some(
            "href"
                | "displayname"
                | "calendar-description"
                | "addressbook-description"
                | "calendar-data"
                | "address-data"
        )
    )
}

fn record_tag_meta(
    cur: &mut DavResponse,
    path: &[String],
    in_supported_comp_set: bool,
    name: &str,
    tag: &quick_xml::events::BytesStart<'_>,
) {
    if path.last().map(String::as_str) == Some("resourcetype")
        && cur.resource_types.len() < MAX_RESOURCE_TYPES
    {
        cur.resource_types.push(name.to_string());
    }
    if name == "comp"
        && in_supported_comp_set
        && cur.supported_components.len() < MAX_SUPPORTED_COMPONENTS
        && let Some(comp_name) = attr_value(tag, "name")
    {
        cur.supported_components.push(comp_name);
    }
}

fn apply_element_text(cur: &mut DavResponse, path: &[String], raw: &str) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    let Some(leaf) = path.last().map(String::as_str) else {
        return;
    };
    let parent = path
        .len()
        .checked_sub(2)
        .and_then(|i| path.get(i))
        .map(String::as_str);

    match (parent, leaf) {
        (Some("response"), "href") if cur.href.is_empty() => {
            cur.href = trimmed.to_string();
        }
        (Some("current-user-principal"), "href") => {
            cur.current_user_principal = Some(trimmed.to_string());
        }
        (Some("calendar-home-set"), "href") => {
            cur.calendar_home_set = Some(trimmed.to_string());
        }
        (Some("addressbook-home-set"), "href") => {
            cur.addressbook_home_set = Some(trimmed.to_string());
        }
        (_, "displayname") => cur.display_name = Some(trimmed.to_string()),
        (_, "calendar-description" | "addressbook-description") => {
            cur.description = Some(trimmed.to_string());
        }
        (_, "calendar-data") => cur.calendar_data = Some(raw.to_string()),
        (_, "address-data") => cur.address_data = Some(raw.to_string()),
        _ => {}
    }
}

fn attr_value(tag: &quick_xml::events::BytesStart<'_>, key: &str) -> Option<String> {
    for attr in tag.attributes().flatten() {
        if attr.key.as_ref() == key {
            return Some(attr.value.into_owned());
        }
    }
    None
}

fn local_name(raw: &str) -> String {
    let stripped = raw.rsplit_once(':').map_or(raw, |(_, local)| local);
    stripped.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    #[test]
    fn parses_caldav_multistatus_with_namespaces() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
        <D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
          <D:response>
            <D:href>/caldav/v2/user@example.com/events/</D:href>
            <D:propstat>
              <D:prop>
                <D:displayname>Personal &amp; Family</D:displayname>
                <D:resourcetype><D:collection/><C:calendar/></D:resourcetype>
                <C:supported-calendar-component-set>
                  <C:comp name="VEVENT"/>
                  <C:comp name="VTODO"/>
                </C:supported-calendar-component-set>
              </D:prop>
            </D:propstat>
          </D:response>
        </D:multistatus>"#;

        let parsed = parse_multistatus(xml).expect("parse multistatus");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].href, "/caldav/v2/user@example.com/events/");
        assert_eq!(parsed[0].display_name.as_deref(), Some("Personal & Family"));
        assert!(parsed[0].resource_types.contains(&"calendar".to_string()));
        assert_eq!(parsed[0].supported_components, vec!["VEVENT", "VTODO"]);
    }

    #[test]
    fn rejects_excessive_xml_nesting_depth_and_doctype() {
        let mut deep = String::new();
        for _ in 0..=MAX_XML_DEPTH {
            deep.push_str("<a>");
        }
        for _ in 0..=MAX_XML_DEPTH {
            deep.push_str("</a>");
        }
        assert!(parse_multistatus(&deep).is_err());

        let doctype = r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x "y">]><multistatus/>"#;
        assert!(parse_multistatus(doctype).is_err());
    }

    #[test]
    fn caps_responses_resource_types_and_supported_components() {
        let mut xml = String::from(
            r#"<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:response><D:href>/a</D:href><D:resourcetype>"#,
        );
        for i in 0..60 {
            let _ = write!(xml, "<D:t{i}/>");
        }
        xml.push_str("</D:resourcetype><C:supported-calendar-component-set>");
        for i in 0..60 {
            let _ = write!(xml, r#"<C:comp name="C{i}"/>"#);
        }
        xml.push_str("</C:supported-calendar-component-set></D:response></D:multistatus>");

        let parsed = parse_multistatus(&xml).expect("parse capped xml");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].resource_types.len(), MAX_RESOURCE_TYPES);
        assert_eq!(
            parsed[0].supported_components.len(),
            MAX_SUPPORTED_COMPONENTS
        );

        let mut many = String::from(r#"<D:multistatus xmlns:D="DAV:">"#);
        for i in 0..(MAX_DAV_RESPONSES + 25) {
            let _ = write!(many, "<D:response><D:href>/r/{i}</D:href></D:response>");
        }
        many.push_str("</D:multistatus>");
        let parsed_many = parse_multistatus(&many).expect("parse capped responses");
        assert_eq!(parsed_many.len(), MAX_DAV_RESPONSES);
    }

    #[test]
    fn sanitizes_bounds_and_redacts_malformed_xml_tag_errors() {
        use crate::sanitize::SecretString;

        let giant_tag = format!(
            "tag_\u{E0049}\u{202E}\u{200B}\x1B[31m_{}",
            "a".repeat(32 * 1024)
        );
        let malformed = format!("<D:multistatus></{giant_tag}>");
        let err = parse_multistatus(&malformed)
            .expect_err("mismatched tag must fail")
            .to_string();
        assert!(!err.contains('\u{E0049}'));
        assert!(!err.contains('\u{202E}'));
        assert!(!err.contains('\u{200B}'));
        assert!(!err.contains('\x1B'));
        assert!(!err.contains('\n'));
        assert!(err.len() < 400, "unexpectedly long XML parse error: {err}");

        let secret = "ya29.a0ARrdaM-super-secret-oauth-token-12345";
        let auth = AuthMethod::OAuth2Bearer {
            username: "alice@example.com".into(),
            access_token: SecretString::new(secret),
        };
        // Place the secret straddling the 240-char output truncation boundary to ensure
        // redaction scans before final truncation and leaks zero prefix characters.
        let straddling = format!("<D:multistatus></{}{secret}>", "x".repeat(180));
        let auth_err = parse_multistatus_for_auth(&straddling, &auth)
            .expect_err("mismatched tag with secret must fail")
            .to_string();
        assert!(
            !auth_err.contains("ya29"),
            "leaked secret prefix: {auth_err}"
        );
        // Also verify `redact_parse_error` directly when an upstream parser error echoes
        // a secret straddling the 240-char output truncation boundary.
        let echoed_err = format!("mismatched end tag </{}{secret}>", "x".repeat(180));
        let redacted = crate::webdav::redact_parse_error(&echoed_err, &auth);
        assert!(
            !redacted.contains("ya29"),
            "leaked secret prefix in redacted error: {redacted}"
        );
        assert!(
            redacted.contains("[response body redacted]"),
            "expected redacted body marker: {redacted}"
        );
    }
}
