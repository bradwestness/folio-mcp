//! Pure-Rust vCard 3.0 / 4.0 parser (`VCARD`).

use crate::caldav::ics::unfold_ical_lines;
use crate::model::ContactRecord;
use crate::sanitize::sanitize_text;

/// Parses one or more `VCARD` blocks from a CardDAV payload.
#[must_use]
pub fn parse_vcards(raw: &str, fallback_id: &str, max_note_chars: usize) -> Vec<ContactRecord> {
    let lines = unfold_ical_lines(raw);
    let mut contacts = Vec::new();
    let mut current: Option<ContactRecord> = None;

    for line in lines {
        if line.eq_ignore_ascii_case("BEGIN:VCARD") {
            current = Some(ContactRecord {
                id: fallback_id.to_string(),
                full_name: String::new(),
                emails: Vec::new(),
                phones: Vec::new(),
                organization: None,
                title: None,
                note: None,
            });
            continue;
        }
        if line.eq_ignore_ascii_case("END:VCARD") {
            if let Some(mut contact) = current.take() {
                if contact.full_name.is_empty() {
                    contact.full_name = contact
                        .emails
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "(unnamed contact)".to_string());
                }
                contacts.push(contact);
            }
            continue;
        }
        if let Some(ref mut contact) = current {
            apply_vcard_property(contact, &line, max_note_chars);
        }
    }

    contacts
}

fn apply_vcard_property(contact: &mut ContactRecord, line: &str, max_note_chars: usize) {
    let Some((key_part, value)) = line.split_once(':') else {
        return;
    };
    let raw_name = key_part.split(';').next().unwrap_or("").trim();
    // Strip optional vCard group prefix (e.g. `item1.EMAIL`).
    let prop_name = raw_name
        .rsplit_once('.')
        .map_or(raw_name, |(_, local)| local)
        .to_ascii_uppercase();
    let val = unescape_vcard_text(value.trim());

    match prop_name.as_str() {
        "UID" if !val.is_empty() => contact.id = val,
        "FN" if !val.is_empty() => contact.full_name = sanitize_text(&val, 256),
        "N" if contact.full_name.is_empty() => {
            let parts: Vec<&str> = val
                .split(';')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if parts.len() >= 2 {
                contact.full_name = sanitize_text(&format!("{} {}", parts[1], parts[0]), 256);
            } else if let Some(only) = parts.first() {
                contact.full_name = sanitize_text(only, 256);
            }
        }
        "EMAIL" if !val.is_empty() => {
            if !contact.emails.iter().any(|e| e.eq_ignore_ascii_case(&val)) {
                contact.emails.push(val);
            }
        }
        "TEL" if !val.is_empty() => {
            let phone = val.strip_prefix("tel:").unwrap_or(&val).to_string();
            if !contact.phones.contains(&phone) {
                contact.phones.push(phone);
            }
        }
        "ORG" if !val.is_empty() => {
            let cleaned = val.replace(';', " · ");
            contact.organization = Some(sanitize_text(&cleaned, 256));
        }
        "TITLE" if !val.is_empty() => {
            contact.title = Some(sanitize_text(&val, 256));
        }
        "NOTE" if !val.is_empty() => {
            contact.note = Some(sanitize_text(&val, max_note_chars));
        }
        _ => {}
    }
}

fn unescape_vcard_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n' | 'N') => out.push('\n'),
                Some('\\') | None => out.push('\\'),
                Some(',') => out.push(','),
                Some(';') => out.push(';'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vcard_with_grouped_properties() {
        let vcf = "BEGIN:VCARD\r\n\
VERSION:3.0\r\n\
UID:contact-42\r\n\
FN:Sarah Connor\r\n\
item1.EMAIL;TYPE=INTERNET:sarah@example.com\r\n\
TEL;TYPE=CELL:+1-555-0100\r\n\
ORG:Cyberdyne;Security\r\n\
TITLE:Lead Engineer\r\n\
NOTE:Met at conference\\nFollow up next week\r\n\
END:VCARD\r\n";

        let contacts = parse_vcards(vcf, "fallback", 1024);
        assert_eq!(contacts.len(), 1);
        let c = &contacts[0];
        assert_eq!(c.id, "contact-42");
        assert_eq!(c.full_name, "Sarah Connor");
        assert_eq!(c.emails, vec!["sarah@example.com"]);
        assert_eq!(c.phones, vec!["+1-555-0100"]);
        assert_eq!(c.organization.as_deref(), Some("Cyberdyne · Security"));
        assert_eq!(c.title.as_deref(), Some("Lead Engineer"));
        assert_eq!(
            c.note.as_deref(),
            Some("Met at conference\nFollow up next week")
        );
    }
}
