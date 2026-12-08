//! Opt-in CardDAV write operations (`create_contact`).

use std::fmt::Write as _;

use uuid::Uuid;

use crate::caldav::write::{escape_ical_text, validate_resource_uid};
use crate::carddav::discover_addressbooks;
use crate::error::{FolioError, Result};
use crate::mail::write::validate_email_address;
use crate::model::{ContactRecord, HttpEndpoint};
use crate::webdav::{append_path_segments, apply_auth, build_http_client, read_http_error};

/// Input payload for creating a new CardDAV contact.
#[derive(Debug, Clone)]
pub struct NewContact {
    /// Formatted full name (`FN`).
    pub full_name: String,
    /// Optional email addresses.
    pub emails: Vec<String>,
    /// Optional phone numbers.
    pub phones: Vec<String>,
    /// Optional organization name.
    pub organization: Option<String>,
    /// Optional job title.
    pub title: Option<String>,
    /// Optional note.
    pub note: Option<String>,
}

/// Creates a new vCard 3.0 contact on the account's primary CardDAV address book.
pub async fn create_contact(endpoint: &HttpEndpoint, input: &NewContact) -> Result<ContactRecord> {
    let client = build_http_client()?;
    let books = discover_addressbooks(&client, endpoint).await?;
    let book_url = books
        .into_iter()
        .next()
        .ok_or_else(|| FolioError::Protocol("no CardDAV addressbook discovered".into()))?;

    let uid = format!("{}@folio-mcp", Uuid::new_v4());
    let (vcard, record) = build_vcard(&uid, input)?;
    let filename = format!("{uid}.vcf");
    let target_url = append_path_segments(&book_url, &[&filename])?;

    let resp = apply_auth(client.put(&target_url), &endpoint.auth)
        .header("Content-Type", "text/vcard; charset=utf-8")
        .header("If-None-Match", "*")
        .body(vcard)
        .send()
        .await
        .map_err(|err| FolioError::Protocol(format!("CardDAV PUT contact failed: {err}")))?;

    if !resp.status().is_success() {
        return Err(read_http_error("CardDAV PUT contact", &endpoint.auth, resp).await);
    }

    Ok(record)
}

/// Builds a strictly escaped RFC 2426 vCard 3.0 payload and its [`ContactRecord`].
pub fn build_vcard(uid: &str, input: &NewContact) -> Result<(String, ContactRecord)> {
    let safe_uid = validate_resource_uid(uid)?;
    let full_name = input.full_name.trim();
    if full_name.is_empty() {
        return Err(FolioError::InvalidArgument(
            "contact full_name must not be empty".into(),
        ));
    }

    let emails: Vec<String> = input
        .emails
        .iter()
        .map(|e| validate_email_address(e))
        .collect::<Result<_>>()?;
    let phones: Vec<String> = input
        .phones
        .iter()
        .map(|p| sanitize_phone(p))
        .collect::<Result<_>>()?;

    let (given, family) = split_display_name(full_name);
    let mut vcf = String::with_capacity(256);
    vcf.push_str("BEGIN:VCARD\r\n");
    vcf.push_str("VERSION:3.0\r\n");
    let _ = write!(vcf, "UID:{safe_uid}\r\n");
    let _ = write!(vcf, "FN:{}\r\n", escape_ical_text(full_name));
    let _ = write!(
        vcf,
        "N:{};{};;;\r\n",
        escape_ical_text(family),
        escape_ical_text(given)
    );
    for email in &emails {
        let _ = write!(vcf, "EMAIL;TYPE=INTERNET:{email}\r\n");
    }
    for phone in &phones {
        let _ = write!(vcf, "TEL;TYPE=CELL:{phone}\r\n");
    }
    if let Some(org) = input
        .organization
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = write!(vcf, "ORG:{}\r\n", escape_ical_text(org));
    }
    if let Some(title) = input
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = write!(vcf, "TITLE:{}\r\n", escape_ical_text(title));
    }
    if let Some(note) = input
        .note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = write!(vcf, "NOTE:{}\r\n", escape_ical_text(note));
    }
    vcf.push_str("END:VCARD\r\n");

    let record = ContactRecord {
        id: safe_uid,
        full_name: full_name.to_string(),
        emails,
        phones,
        organization: input.organization.clone().filter(|s| !s.trim().is_empty()),
        title: input.title.clone().filter(|s| !s.trim().is_empty()),
        note: input.note.clone().filter(|s| !s.trim().is_empty()),
    };

    Ok((vcf, record))
}

fn sanitize_phone(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
        return Err(FolioError::InvalidArgument(format!(
            "invalid phone number: '{trimmed}'"
        )));
    }
    Ok(trimmed.to_string())
}

fn split_display_name(full_name: &str) -> (&str, &str) {
    match full_name.rsplit_once(' ') {
        Some((first, last)) => (first.trim(), last.trim()),
        None => (full_name, ""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_escaped_vcard() {
        let (vcf, rec) = build_vcard(
            "c-1@folio-mcp",
            &NewContact {
                full_name: "Ada Lovelace".into(),
                emails: vec!["ada@example.com".into()],
                phones: vec!["+1-555-0199".into()],
                organization: Some("Analytical Engine, Inc.".into()),
                title: Some("Chief Architect".into()),
                note: Some("Line 1\nLine 2".into()),
            },
        )
        .expect("build vcard");
        assert!(vcf.contains("FN:Ada Lovelace\r\n"));
        assert!(vcf.contains("N:Lovelace;Ada;;;\r\n"));
        assert!(vcf.contains("ORG:Analytical Engine\\, Inc.\r\n"));
        assert!(vcf.contains("NOTE:Line 1\\nLine 2\r\n"));
        assert_eq!(rec.emails, vec!["ada@example.com"]);
    }
}
