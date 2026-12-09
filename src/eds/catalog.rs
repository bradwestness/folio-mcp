//! Evolution Data Server (EDS) source catalog and parent-hierarchy resolver.

use std::collections::{HashMap, HashSet};

use crate::eds::ini::{ParsedSource, parse_source_ini};
use crate::eds::sexp::{MAX_EDS_UID_BYTES, format_eds_calendar_id};
use crate::model::CalendarSummary;
use crate::sanitize::sanitize_single_line;

/// Maximum raw EDS `Source` entries inspected from `SourceManager`.
pub const MAX_EDS_SOURCES: usize = 512;
/// Maximum parent-chain hops when resolving GOA ownership and ancestor enabled state.
const MAX_PARENT_HOPS: usize = 16;
/// Maximum calendar sources retained in an [`EdsCatalog`].
pub const MAX_EDS_CALENDARS: usize = 64;
/// Maximum address book sources retained in an [`EdsCatalog`].
pub const MAX_EDS_ADDRESSBOOKS: usize = 32;

/// A discovered, enabled EDS Calendar source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdsCalendarSource {
    /// Raw EDS source UID passed to `CalendarFactory.OpenCalendar`.
    pub uid: String,
    /// Sanitized human-readable calendar name.
    pub display_name: String,
    /// EDS calendar backend name (e.g. `caldav`, `local`, `webcal`).
    pub backend_name: Option<String>,
    /// Owning GNOME Online Accounts ID if this calendar belongs to a GOA collection.
    pub goa_account_id: Option<String>,
    /// Whether the calendar is selected/active in GNOME Calendar / Evolution.
    pub selected: bool,
    /// Display sort order reported by EDS (`u32::MAX` when unset).
    pub order: u32,
}

impl EdsCalendarSource {
    /// Converts this EDS source into a public [`CalendarSummary`] with an `eds:<uid>` ID.
    #[must_use]
    pub fn to_summary(&self) -> CalendarSummary {
        let description = self
            .backend_name
            .as_deref()
            .map(|b| format!("EDS local cache ({b})"))
            .or_else(|| Some("EDS local cache".to_string()));
        CalendarSummary {
            id: format_eds_calendar_id(&self.uid),
            name: self.display_name.clone(),
            description,
            components: vec!["VEVENT".to_string()],
        }
    }
}

/// A discovered, enabled EDS Address Book source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdsAddressBookSource {
    /// Raw EDS source UID passed to `AddressBookFactory.OpenAddressBook`.
    pub uid: String,
    /// Sanitized human-readable address book name.
    pub display_name: String,
    /// EDS address book backend name (e.g. `carddav`, `local`, `google`).
    pub backend_name: Option<String>,
    /// Owning GNOME Online Accounts ID if this address book belongs to a GOA collection.
    pub goa_account_id: Option<String>,
    /// Display sort order reported by EDS (`u32::MAX` when unset).
    pub order: u32,
}

/// Catalog of enabled EDS Calendar and Address Book sources partitioned by GOA ownership.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EdsCatalog {
    /// All enabled calendars across GOA-linked and local/standalone EDS sources.
    pub calendars: Vec<EdsCalendarSource>,
    /// All enabled address books across GOA-linked and local/standalone EDS sources.
    pub addressbooks: Vec<EdsAddressBookSource>,
}

impl EdsCatalog {
    /// Returns enabled calendars linked to the given GNOME Online Accounts ID.
    #[must_use]
    pub fn calendars_for_goa(&self, goa_account_id: &str) -> Vec<&EdsCalendarSource> {
        self.calendars
            .iter()
            .filter(|c| {
                c.goa_account_id
                    .as_deref()
                    .is_some_and(|id| id.eq_ignore_ascii_case(goa_account_id))
            })
            .collect()
    }

    /// Returns enabled address books linked to the given GNOME Online Accounts ID.
    #[must_use]
    pub fn addressbooks_for_goa(&self, goa_account_id: &str) -> Vec<&EdsAddressBookSource> {
        self.addressbooks
            .iter()
            .filter(|b| {
                b.goa_account_id
                    .as_deref()
                    .is_some_and(|id| id.eq_ignore_ascii_case(goa_account_id))
            })
            .collect()
    }

    /// Returns enabled local/standalone calendars not owned by any GOA account.
    #[must_use]
    pub fn local_calendars(&self) -> Vec<&EdsCalendarSource> {
        self.calendars
            .iter()
            .filter(|c| c.goa_account_id.is_none())
            .collect()
    }

    /// Returns enabled local/standalone address books not owned by any GOA account.
    #[must_use]
    pub fn local_addressbooks(&self) -> Vec<&EdsAddressBookSource> {
        self.addressbooks
            .iter()
            .filter(|b| b.goa_account_id.is_none())
            .collect()
    }
}

/// Parses raw `(uid, ini_data)` EDS `Source` pairs into a resolved [`EdsCatalog`].
#[must_use]
pub fn parse_eds_catalog<S1: AsRef<str>, S2: AsRef<str>>(raw_sources: &[(S1, S2)]) -> EdsCatalog {
    let mut by_uid: HashMap<String, ParsedSource> = HashMap::new();
    for (uid_ref, data_ref) in raw_sources.iter().take(MAX_EDS_SOURCES) {
        let uid = uid_ref.as_ref().trim();
        if uid.is_empty() || uid.len() > MAX_EDS_UID_BYTES || uid.chars().any(char::is_control) {
            continue;
        }
        let parsed = parse_source_ini(uid, data_ref.as_ref());
        by_uid.insert(uid.to_string(), parsed);
    }

    let mut calendars = Vec::new();
    let mut addressbooks = Vec::new();

    for source in by_uid.values() {
        let chain = resolve_ancestor_chain(source, &by_uid);
        if !chain.enabled {
            continue;
        }

        if let Some(cal) = &source.calendar
            && cal.enabled
            && chain.calendar_enabled
            && !is_synthetic_contacts_calendar(cal.backend_name.as_deref())
        {
            calendars.push(EdsCalendarSource {
                uid: source.uid.clone(),
                display_name: choose_display_name(source),
                backend_name: cal.backend_name.clone(),
                goa_account_id: chain.goa_account_id.clone(),
                selected: cal.selected,
                order: cal.order,
            });
        }

        if let Some(ab) = &source.addressbook
            && ab.enabled
            && chain.contacts_enabled
        {
            addressbooks.push(EdsAddressBookSource {
                uid: source.uid.clone(),
                display_name: choose_display_name(source),
                backend_name: ab.backend_name.clone(),
                goa_account_id: chain.goa_account_id.clone(),
                order: ab.order,
            });
        }
    }

    calendars.sort_by(|a, b| {
        b.selected
            .cmp(&a.selected)
            .then_with(|| a.order.cmp(&b.order))
            .then_with(|| {
                a.display_name
                    .to_lowercase()
                    .cmp(&b.display_name.to_lowercase())
            })
            .then_with(|| a.uid.cmp(&b.uid))
    });
    calendars.truncate(MAX_EDS_CALENDARS);

    addressbooks.sort_by(|a, b| {
        a.order
            .cmp(&b.order)
            .then_with(|| {
                a.display_name
                    .to_lowercase()
                    .cmp(&b.display_name.to_lowercase())
            })
            .then_with(|| a.uid.cmp(&b.uid))
    });
    addressbooks.truncate(MAX_EDS_ADDRESSBOOKS);

    EdsCatalog {
        calendars,
        addressbooks,
    }
}

struct AncestorResolution {
    enabled: bool,
    calendar_enabled: bool,
    contacts_enabled: bool,
    goa_account_id: Option<String>,
}

fn resolve_ancestor_chain(
    start: &ParsedSource,
    by_uid: &HashMap<String, ParsedSource>,
) -> AncestorResolution {
    let mut enabled = start.enabled;
    let mut calendar_enabled = start.collection_calendar_enabled.unwrap_or(true);
    let mut contacts_enabled = start.collection_contacts_enabled.unwrap_or(true);
    let mut goa_account_id = start.goa_account_id.clone();

    let mut visited = HashSet::new();
    visited.insert(start.uid.as_str());

    let mut current_parent = start.parent.as_deref();
    for _ in 0..MAX_PARENT_HOPS {
        let Some(parent_uid) = current_parent else {
            break;
        };
        if !visited.insert(parent_uid) {
            // Cycle detected; fail closed by ignoring cyclic source.
            enabled = false;
            current_parent = None;
            break;
        }
        let Some(parent) = by_uid.get(parent_uid) else {
            // Only built-in local stubs may be absent in synthetic fixtures; any missing
            // unknown parent (e.g. a truncated or unloaded GOA collection) fails closed so
            // child sources can never leak into `eds_local`.
            if !is_builtin_local_stub(parent_uid) {
                enabled = false;
            }
            current_parent = None;
            break;
        };
        if !parent.enabled {
            enabled = false;
        }
        if parent.collection_calendar_enabled == Some(false) {
            calendar_enabled = false;
        }
        if parent.collection_contacts_enabled == Some(false) {
            contacts_enabled = false;
        }
        if goa_account_id.is_none() && parent.goa_account_id.is_some() {
            goa_account_id.clone_from(&parent.goa_account_id);
        }
        current_parent = parent.parent.as_deref();
    }

    if current_parent.is_some() {
        // Ancestor chain exceeded MAX_PARENT_HOPS without reaching a root; fail closed.
        enabled = false;
    }

    AncestorResolution {
        enabled,
        calendar_enabled,
        contacts_enabled,
        goa_account_id,
    }
}

fn is_builtin_local_stub(uid: &str) -> bool {
    uid == "local-stub"
}

/// Returns `true` for EDS's synthetic cross-account `contacts` calendar backend
/// (`e-cal-backend-contacts`, e.g. `Birthdays & Anniversaries`), which aggregates contact
/// dates across all address books in EDS regardless of GOA account filters.
fn is_synthetic_contacts_calendar(backend_name: Option<&str>) -> bool {
    backend_name.is_some_and(|b| b.eq_ignore_ascii_case("contacts"))
}

fn choose_display_name(source: &ParsedSource) -> String {
    source
        .display_name
        .as_deref()
        .map(|s| sanitize_single_line(s, 256))
        .filter(|s| !s.is_empty())
        .or_else(|| {
            source
                .webdav_display_name
                .as_deref()
                .map(|s| sanitize_single_line(s, 256))
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| sanitize_single_line(&source.uid, 256))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_goa_linked_and_local_sources_and_skips_disabled() {
        let sources = vec![
            (
                "goa-col-1",
                "[Data Source]\nDisplayName=Work Google\nEnabled=true\nParent=\n\
                 [Collection]\nBackendName=google\nCalendarEnabled=true\nContactsEnabled=true\n\
                 [GNOME Online Accounts]\nAccountId=account_work_1\n",
            ),
            (
                "cal-primary",
                "[Data Source]\nDisplayName[fr]=Travail\nDisplayName=Work\\sPrimary\nEnabled=true\nParent=goa-col-1\n\
                 [Calendar]\nBackendName=caldav\nSelected=true\nOrder=1\n",
            ),
            (
                "cal-secondary",
                "[Data Source]\nDisplayName=Holidays\nEnabled=true\nParent=goa-col-1\n\
                 [Calendar]\nBackendName=caldav\nSelected=false\nOrder=0\n",
            ),
            (
                "ab-work",
                "[Data Source]\nDisplayName=Work Contacts\nEnabled=true\nParent=goa-col-1\n\
                 [Address Book]\nBackendName=carddav\nOrder=1\n",
            ),
            (
                "local-stub",
                "[Data Source]\nDisplayName=On This Computer\nEnabled=true\nParent=\n",
            ),
            (
                "system-calendar",
                "[Data Source]\nDisplayName=Personal\nEnabled=true\nParent=local-stub\n\
                 [Calendar]\nBackendName=local\n",
            ),
            (
                "system-address-book",
                "[Data Source]\nDisplayName=Personal\nEnabled=true\nParent=local-stub\n\
                 [Address Book]\nBackendName=local\n",
            ),
            (
                "disabled-col",
                "[Data Source]\nDisplayName=Disabled Account\nEnabled=false\nParent=\n\
                 [GNOME Online Accounts]\nAccountId=account_disabled\n",
            ),
            (
                "disabled-child-cal",
                "[Data Source]\nDisplayName=Hidden Cal\nEnabled=true\nParent=disabled-col\n\
                 [Calendar]\nBackendName=caldav\n",
            ),
            (
                "cal-disabled-col",
                "[Data Source]\nDisplayName=Contacts Only GOA\nEnabled=true\nParent=\n\
                 [Collection]\nCalendarEnabled=false\nContactsEnabled=true\n\
                 [GNOME Online Accounts]\nAccountId=account_contacts_only\n",
            ),
            (
                "cal-blocked-by-col",
                "[Data Source]\nDisplayName=Disabled Cal\nEnabled=true\nParent=cal-disabled-col\n\
                 [Calendar]\nBackendName=caldav\n",
            ),
        ];

        let catalog = parse_eds_catalog(&sources);

        let goa_cals = catalog.calendars_for_goa("account_work_1");
        assert_eq!(goa_cals.len(), 2);
        assert_eq!(goa_cals[0].uid, "cal-primary");
        assert_eq!(goa_cals[0].display_name, "Work Primary");
        assert_eq!(goa_cals[0].to_summary().id, "eds:cal-primary");
        assert_eq!(goa_cals[1].uid, "cal-secondary");

        let goa_books = catalog.addressbooks_for_goa("account_work_1");
        assert_eq!(goa_books.len(), 1);
        assert_eq!(goa_books[0].uid, "ab-work");

        let local_cals = catalog.local_calendars();
        assert_eq!(local_cals.len(), 1);
        assert_eq!(local_cals[0].uid, "system-calendar");

        let local_books = catalog.local_addressbooks();
        assert_eq!(local_books.len(), 1);
        assert_eq!(local_books[0].uid, "system-address-book");

        assert_eq!(catalog.calendars_for_goa("account_disabled").len(), 0);
        assert_eq!(catalog.calendars_for_goa("account_contacts_only").len(), 0);
    }

    #[test]
    fn parent_cycles_fail_closed_without_infinite_loop() {
        let sources = vec![
            (
                "cyc-a",
                "[Data Source]\nDisplayName=Cycle A\nParent=cyc-b\n[Calendar]\nBackendName=local\n",
            ),
            (
                "cyc-b",
                "[Data Source]\nDisplayName=Cycle B\nParent=cyc-a\n",
            ),
        ];
        let catalog = parse_eds_catalog(&sources);
        assert_eq!(catalog.calendars.len(), 0);
    }

    #[test]
    fn sanitizes_display_names_and_falls_back_to_webdav_or_uid() {
        let sources = vec![
            (
                "cal-webdav-name",
                "[Data Source]\nDisplayName=\u{200B}\u{E0049}\n\
                 [WebDAV Backend]\nDisplayName=Team\u{202E}\\nEvents\n\
                 [Calendar]\nBackendName=caldav\n",
            ),
            (
                "cal-uid-fallback",
                "[Data Source]\nDisplayName=\n[Calendar]\nBackendName=local\n",
            ),
        ];
        let catalog = parse_eds_catalog(&sources);
        assert_eq!(catalog.calendars.len(), 2);
        let by_id: HashMap<_, _> = catalog
            .calendars
            .iter()
            .map(|c| (c.uid.as_str(), c.display_name.as_str()))
            .collect();
        assert_eq!(by_id["cal-webdav-name"], "Team Events");
        assert_eq!(by_id["cal-uid-fallback"], "cal-uid-fallback");
    }
}
