//! Pure-Rust normalization, sanitization, filtering, and bounds enforcement for
//! macOS `Contacts.framework` records.

use std::collections::HashSet;

use crate::carddav::query::{matches_contact_id, matches_contact_query};
use crate::model::ContactRecord;
use crate::sanitize::{sanitize_single_line, sanitize_text};

/// Maximum contacts collected from `Contacts.framework` before sorting and truncating.
pub const MAX_MACOS_CONTACTS: usize = 2_000;

const MAX_CONTACT_VALUES: usize = 32;

/// Raw contact record extracted from a `CNContact`.
#[derive(Debug, Clone)]
pub struct RawMacContact {
    /// `CNContact.identifier`.
    pub identifier: String,
    /// `CNContact.givenName`.
    pub given_name: String,
    /// `CNContact.middleName`.
    pub middle_name: String,
    /// `CNContact.familyName`.
    pub family_name: String,
    /// `CNContact.nickname`.
    pub nickname: String,
    /// `CNContact.organizationName`.
    pub organization: String,
    /// `CNContact.jobTitle`.
    pub job_title: String,
    /// Email addresses from `CNContact.emailAddresses`.
    pub emails: Vec<String>,
    /// Phone numbers from `CNContact.phoneNumbers`.
    pub phones: Vec<String>,
    /// Optional `CNContact.note` (present only when key is available/entitled).
    pub note: Option<String>,
}

/// Converts a [`RawMacContact`] into a sanitized [`ContactRecord`].
#[must_use]
pub fn normalize_contact(raw: RawMacContact, max_note_chars: usize) -> ContactRecord {
    let id = sanitize_single_line(&raw.identifier, 256);
    let emails: Vec<String> = raw
        .emails
        .into_iter()
        .map(|e| sanitize_single_line(&e, 256))
        .filter(|e| !e.is_empty())
        .take(MAX_CONTACT_VALUES)
        .collect();
    let phones: Vec<String> = raw
        .phones
        .into_iter()
        .map(|p| sanitize_single_line(&p, 128))
        .filter(|p| !p.is_empty())
        .take(MAX_CONTACT_VALUES)
        .collect();
    let organization = Some(sanitize_single_line(&raw.organization, 256)).filter(|s| !s.is_empty());
    let title = Some(sanitize_single_line(&raw.job_title, 256)).filter(|s| !s.is_empty());
    let full_name = build_contact_full_name(
        &raw.given_name,
        &raw.middle_name,
        &raw.family_name,
        &raw.nickname,
        organization.as_deref(),
        emails.first().map(String::as_str),
        &id,
    );
    let note = raw
        .note
        .as_deref()
        .map(|n| sanitize_text(n, max_note_chars))
        .filter(|n| !n.is_empty());

    ContactRecord {
        id,
        full_name,
        emails,
        phones,
        organization,
        title,
        note,
    }
}

/// Sanitizes, deduplicates, filters, sorts, and bounds raw macOS contacts for `search_contacts`.
#[must_use]
pub fn normalize_contacts_search(
    raw: Vec<RawMacContact>,
    query: Option<&str>,
    limit: usize,
    max_note_chars: usize,
) -> Vec<ContactRecord> {
    if limit == 0 {
        return Vec::new();
    }
    let trimmed_query = query.map(str::trim).filter(|s| !s.is_empty());
    let mut contacts = Vec::new();
    let mut seen = HashSet::new();

    for item in raw.into_iter().take(MAX_MACOS_CONTACTS) {
        let record = normalize_contact(item, max_note_chars);
        if !matches_contact_query(&record, trimmed_query) {
            continue;
        }
        if !record.id.is_empty() && !seen.insert(record.id.to_ascii_lowercase()) {
            continue;
        }
        contacts.push(record);
    }

    contacts.sort_by(|a, b| {
        a.full_name
            .to_lowercase()
            .cmp(&b.full_name.to_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    contacts.truncate(limit);
    contacts
}

/// Finds a single contact matching `contact_id` (by identifier or exact email).
#[must_use]
pub fn find_mac_contact_exact(
    raw: Vec<RawMacContact>,
    contact_id: &str,
    max_note_chars: usize,
) -> Option<ContactRecord> {
    let target = contact_id.trim();
    if target.is_empty() {
        return None;
    }
    for item in raw.into_iter().take(MAX_MACOS_CONTACTS) {
        let record = normalize_contact(item, max_note_chars);
        if matches_contact_id(&record, target) {
            return Some(record);
        }
    }
    None
}

fn build_contact_full_name(
    given: &str,
    middle: &str,
    family: &str,
    nickname: &str,
    org: Option<&str>,
    email: Option<&str>,
    fallback_id: &str,
) -> String {
    let parts: Vec<String> = [given, middle, family]
        .into_iter()
        .map(|p| sanitize_single_line(p, 128))
        .filter(|p| !p.is_empty())
        .collect();
    if !parts.is_empty() {
        return sanitize_single_line(&parts.join(" "), 256);
    }
    let nick = sanitize_single_line(nickname, 256);
    if !nick.is_empty() {
        return nick;
    }
    if let Some(o) = org {
        return o.to_string();
    }
    if let Some(e) = email {
        return e.to_string();
    }
    if !fallback_id.is_empty() {
        return fallback_id.to_string();
    }
    "(unnamed contact)".to_string()
}
