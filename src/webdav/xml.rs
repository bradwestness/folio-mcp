//! WebDAV XML `<multistatus>` parsing and escaping helpers.

use quick_xml::Reader;
use quick_xml::events::Event;

use crate::error::{FolioError, Result};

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

/// Parses a WebDAV `<multistatus>` XML document into a list of [`DavResponse`] records.
pub fn parse_multistatus(xml: &str) -> Result<Vec<DavResponse>> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut responses = Vec::new();
    let mut current: Option<DavResponse> = None;
    let mut path: Vec<String> = Vec::new();
    let mut text_acc = String::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = local_name(e.name().as_ref());
                if name == "response" {
                    current = Some(DavResponse::default());
                } else if let Some(ref mut cur) = current {
                    record_tag_meta(cur, &path, &name, &e);
                }
                path.push(name);
                text_acc.clear();
            }
            Ok(Event::Empty(e)) => {
                let name = local_name(e.name().as_ref());
                if let Some(ref mut cur) = current {
                    record_tag_meta(cur, &path, &name, &e);
                }
            }
            Ok(Event::Text(e)) => {
                text_acc.push_str(&e.into_inner());
            }
            Ok(Event::GeneralRef(e)) => {
                if let Ok(Some(ch)) = e.resolve_char_ref() {
                    text_acc.push(ch);
                } else if let Some(resolved) = quick_xml::escape::resolve_xml_entity(e.as_ref()) {
                    text_acc.push_str(resolved);
                } else {
                    text_acc.push('&');
                    text_acc.push_str(e.as_ref());
                    text_acc.push(';');
                }
            }
            Ok(Event::CData(e)) => {
                text_acc.push_str(&e.into_inner());
            }
            Ok(Event::End(e)) => {
                let name = local_name(e.name().as_ref());
                if let Some(ref mut cur) = current {
                    apply_element_text(cur, &path, &text_acc);
                }
                if name == "response"
                    && let Some(finished) = current.take()
                {
                    responses.push(finished);
                }
                path.pop();
                text_acc.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(FolioError::Parse(format!(
                    "malformed WebDAV XML response: {err}"
                )));
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(responses)
}

fn record_tag_meta(
    cur: &mut DavResponse,
    path: &[String],
    name: &str,
    tag: &quick_xml::events::BytesStart<'_>,
) {
    if path.last().map(String::as_str) == Some("resourcetype") {
        cur.resource_types.push(name.to_string());
    }
    if name == "comp"
        && path.iter().any(|p| p == "supported-calendar-component-set")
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
}
