//! Pure-Rust normalization, sanitization, filtering, and bounds enforcement for
//! macOS `EventKit` and `Contacts.framework` records.

pub use crate::macos::normalize_contacts::{
    MAX_MACOS_CONTACTS, RawMacContact, find_mac_contact_exact, normalize_contact,
    normalize_contacts_search,
};
pub use crate::macos::normalize_eventkit::{
    MAX_MACOS_CALENDARS, MAX_MACOS_EVENTS, MAX_MACOS_TASK_LISTS, MAX_MACOS_TASKS, RawMacCalendar,
    RawMacEvent, RawMacReminder, RawMacReminderList, chunk_eventkit_window, format_date_components,
    normalize_calendars, normalize_events, normalize_reminder_lists, normalize_reminders,
    resolve_ek_target_id,
};
