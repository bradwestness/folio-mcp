//! Pure-Rust vCard 3.0 / 4.0 parser (`VCARD`).

use crate::model::ContactRecord;
use crate::sanitize::{sanitize_single_line, sanitize_text};
use crate::webdav::content_line::{
    for_each_unfolded_line, split_content_line, split_unescaped_semicolons,
    strip_prefix_ignore_ascii_case, unescape_dav_text,
};

const MAX_PARSED_CONTACTS: usize = 4_096;
const MAX_CONTACT_VALUES: usize = 32;

/// Parses one or more `VCARD` blocks from a CardDAV payload.
#[must_use]
pub fn parse_vcards(raw: &str, fallback_id: &str, max_note_chars: usize) -> Vec<ContactRecord> {
    let safe_fallback_id = sanitize_single_line(fallback_id, 256);
    let mut contacts = Vec::new();
    let mut current: Option<ContactRecord> = None;

    for_each_unfolded_line(raw, |line| {
        if contacts.len() >= MAX_PARSED_CONTACTS {
            return;
        }
        if line.eq_ignore_ascii_case("BEGIN:VCARD") {
            current = Some(ContactRecord {
                id: safe_fallback_id.clone(),
                full_name: String::new(),
                emails: Vec::new(),
                phones: Vec::new(),
                organization: None,
                title: None,
                note: None,
            });
            return;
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
            return;
        }
        if let Some(ref mut contact) = current {
            apply_vcard_property(contact, line, max_note_chars);
        }
    });

    contacts
}

fn apply_vcard_property(contact: &mut ContactRecord, line: &str, max_note_chars: usize) {
    let Some((raw_name, _params, value)) = split_content_line(line) else {
        return;
    };
    // Strip optional vCard group prefix (e.g. `item1.EMAIL`).
    let local_name = raw_name
        .rsplit_once('.')
        .map_or(raw_name, |(_, local)| local);
    if local_name.len() > 32 {
        return;
    }

    match local_name.to_ascii_uppercase().as_str() {
        "UID" => {
            let uid = sanitize_single_line(&unescape_dav_text(value.trim()), 256);
            if !uid.is_empty() {
                contact.id = uid;
            }
        }
        "FN" => {
            let name = sanitize_single_line(&unescape_dav_text(value.trim()), 256);
            if !name.is_empty() {
                contact.full_name = name;
            }
        }
        "N" if contact.full_name.is_empty() => {
            let formatted = format_structured_name(value.trim());
            if !formatted.is_empty() {
                contact.full_name = formatted;
            }
        }
        "EMAIL" if contact.emails.len() < MAX_CONTACT_VALUES => {
            let email = sanitize_single_line(&unescape_dav_text(value.trim()), 256);
            if !email.is_empty()
                && !contact
                    .emails
                    .iter()
                    .any(|e| e.eq_ignore_ascii_case(&email))
            {
                contact.emails.push(email);
            }
        }
        "TEL" if contact.phones.len() < MAX_CONTACT_VALUES => {
            let unescaped = unescape_dav_text(value.trim());
            let trimmed = unescaped.trim();
            let raw_phone = strip_prefix_ignore_ascii_case(trimmed, "tel:").unwrap_or(trimmed);
            let phone = sanitize_single_line(raw_phone, 64);
            if !phone.is_empty() && !contact.phones.contains(&phone) {
                contact.phones.push(phone);
            }
        }
        "ORG" => {
            let org = format_structured_org(value.trim());
            if !org.is_empty() {
                contact.organization = Some(org);
            }
        }
        "TITLE" => {
            let title = sanitize_single_line(&unescape_dav_text(value.trim()), 256);
            if !title.is_empty() {
                contact.title = Some(title);
            }
        }
        "NOTE" => {
            let note = sanitize_text(&unescape_dav_text(value.trim()), max_note_chars);
            if !note.is_empty() {
                contact.note = Some(note);
            }
        }
        _ => {}
    }
}

/// Formats RFC 6350 §6.2.2 / RFC 2426 §3.1.2 structured `N` (`Family;Given;Additional;Prefix;Suffix`)
/// into display order (`Prefix Given Additional Family Suffix`).
fn format_structured_name(raw: &str) -> String {
    let slots: Vec<String> = split_unescaped_semicolons(raw)
        .into_iter()
        .take(5)
        .map(|slot| sanitize_single_line(&unescape_dav_text(slot.trim()), 128))
        .collect();
    let get = |idx: usize| slots.get(idx).map_or("", String::as_str);
    let ordered = [get(3), get(1), get(2), get(0), get(4)];
    let joined: Vec<&str> = ordered.into_iter().filter(|s| !s.is_empty()).collect();
    sanitize_single_line(&joined.join(" "), 256)
}

/// Formats RFC 6350 §6.6.4 structured `ORG` (`OrgName;Unit1;Unit2...`), preserving escaped
/// semicolons inside components and dropping empty trailing/blank components.
fn format_structured_org(raw: &str) -> String {
    let parts: Vec<String> = split_unescaped_semicolons(raw)
        .into_iter()
        .take(16)
        .map(|part| sanitize_single_line(&unescape_dav_text(part.trim()), 256))
        .filter(|part| !part.is_empty())
        .collect();
    sanitize_single_line(&parts.join(" · "), 256)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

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

    #[test]
    fn parses_bom_quoted_params_escaped_semicolons_and_positional_n() {
        let vcf_quoted = "\u{FEFF}BEGIN:VCARD\r\n\
VERSION:4.0\r\n\
FN;ALTREP=\"https://example.com/me\":Ada Lovelace\r\n\
TEL:TEL:+1-555-0199\r\n\
ORG:Smith\\; Sons;R&D;\r\n\
END:VCARD\r\n";
        let c1 = &parse_vcards(vcf_quoted, "fb", 1024)[0];
        assert_eq!(c1.full_name, "Ada Lovelace");
        assert_eq!(c1.phones, vec!["+1-555-0199"]);
        assert_eq!(c1.organization.as_deref(), Some("Smith; Sons · R&D"));

        // Positional N slots: family + suffix without given name -> "Smith Jr."
        let vcf_n = "BEGIN:VCARD\r\nN:Smith;;;;Jr.\r\nORG:;\r\nEND:VCARD\r\n";
        let c2 = &parse_vcards(vcf_n, "fb", 1024)[0];
        assert_eq!(c2.full_name, "Smith Jr.");
        assert_eq!(c2.organization, None);

        // Escaped semicolon in N family name
        let vcf_n_esc = "BEGIN:VCARD\r\nN:de\\;la Cruz;Juan;;;\r\nORG:Acme Corp;\r\nEND:VCARD\r\n";
        let c3 = &parse_vcards(vcf_n_esc, "fb", 1024)[0];
        assert_eq!(c3.full_name, "Juan de;la Cruz");
        assert_eq!(c3.organization.as_deref(), Some("Acme Corp"));
    }

    #[test]
    fn sanitizes_and_bounds_uid_email_tel_and_fallback_name() {
        let mut vcf = String::from(
            "BEGIN:VCARD\r\n\
             UID:uid\\n\u{E0049}\u{202E}1\r\n\
             EMAIL:alice\u{200B}@example.com\r\n\
             TEL:tel:+1-555\u{202E}-0100\r\n",
        );
        for i in 0..80 {
            let _ = write!(vcf, "EMAIL:u{i}@example.com\r\n");
            let _ = write!(vcf, "TEL:+1-555-{i:04}\r\n");
        }
        vcf.push_str("END:VCARD\r\n");

        let contacts = parse_vcards(&vcf, "bad\u{202E}fb", 1024);
        assert_eq!(contacts.len(), 1);
        let c = &contacts[0];
        assert_eq!(c.id, "uid 1");
        assert_eq!(c.full_name, "alice@example.com");
        assert_eq!(c.emails.len(), MAX_CONTACT_VALUES);
        assert_eq!(c.phones.len(), MAX_CONTACT_VALUES);
        assert_eq!(c.phones[0], "+1-555-0100");
        assert!(!c.full_name.contains('\u{200B}'));
    }
}
