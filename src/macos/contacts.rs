//! macOS `Contacts.framework` FFI adapter (`objc2-contacts`) for strictly read-only
//! contact search and lookup.
//!
//! All Objective-C calls are isolated here behind `#[allow(unsafe_code)]`, wrapped in
//! `autoreleasepool`, and executed on `tokio::task::spawn_blocking` with a 15-second timeout.
//! Handles macOS 13+ `CNContactNoteKey` entitlement restrictions gracefully without throwing.

#![allow(unsafe_code)]

use std::cell::RefCell;
use std::ptr::NonNull;
use std::time::Duration;

use block2::StackBlock;
use objc2::AnyThread;
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::{Bool, ProtocolObject};
use objc2_contacts::{
    CNAuthorizationStatus, CNContact, CNContactEmailAddressesKey, CNContactFamilyNameKey,
    CNContactFetchRequest, CNContactGivenNameKey, CNContactIdentifierKey, CNContactJobTitleKey,
    CNContactMiddleNameKey, CNContactNicknameKey, CNContactNoteKey, CNContactOrganizationNameKey,
    CNContactPhoneNumbersKey, CNContactStore, CNEntityType, CNKeyDescriptor,
};
use objc2_foundation::{NSArray, NSError};

use crate::error::{FolioError, Result};
use crate::macos::MacosAuthStatus;
use crate::macos::normalize::{
    MAX_MACOS_CONTACTS, RawMacContact, find_mac_contact_exact, normalize_contacts_search,
};
use crate::model::ContactRecord;
use crate::sanitize::sanitize_single_line;

const CONTACTS_TIMEOUT: Duration = Duration::from_secs(15);
/// Apple `CNErrorCodeUnauthorized` (returned on macOS 13+ when `CNContactNoteKey` is fetched
/// by a binary lacking the `com.apple.developer.contacts.notes` entitlement).
const CN_ERROR_CODE_UNAUTHORIZED: isize = 102;

/// Returns the current non-blocking macOS TCC authorization status for Contacts.
#[must_use]
pub fn contacts_auth_status() -> MacosAuthStatus {
    // SAFETY: `authorizationStatusForEntityType:` is a thread-safe class method with no
    // preconditions and never triggers UI prompts.
    let raw = unsafe { CNContactStore::authorizationStatusForEntityType(CNEntityType::Contacts) };
    match raw {
        CNAuthorizationStatus::Authorized => MacosAuthStatus::Authorized,
        CNAuthorizationStatus::Limited => MacosAuthStatus::Limited,
        CNAuthorizationStatus::NotDetermined => MacosAuthStatus::NotDetermined,
        CNAuthorizationStatus::Restricted => MacosAuthStatus::Restricted,
        // Covers `Denied` and any unknown future authorization status.
        _ => MacosAuthStatus::Denied,
    }
}

/// Searches macOS `Contacts.framework` contacts (read-only).
pub async fn search_contacts(
    query: Option<&str>,
    limit: usize,
    max_note_chars: usize,
) -> Result<Vec<ContactRecord>> {
    ensure_readable()?;
    if limit == 0 {
        return Ok(Vec::new());
    }
    let query_owned = query.map(ToString::to_string);
    run_blocking("search_contacts", move || {
        let raw = enumerate_all_contacts()?;
        Ok(normalize_contacts_search(
            raw,
            query_owned.as_deref(),
            limit,
            max_note_chars,
        ))
    })
    .await
}

/// Looks up a single macOS contact by identifier or exact email address (read-only).
pub async fn get_contact(contact_id: &str, max_note_chars: usize) -> Result<ContactRecord> {
    let target = contact_id.trim();
    if target.is_empty() {
        return Err(FolioError::InvalidArgument(
            "contact_id must not be empty".into(),
        ));
    }
    ensure_readable()?;
    let target_owned = target.to_string();
    let display_id = contact_id.to_string();
    run_blocking("get_contact", move || {
        let raw = enumerate_all_contacts()?;
        find_mac_contact_exact(raw, &target_owned, max_note_chars)
            .ok_or_else(|| FolioError::InvalidArgument(format!("contact '{display_id}' not found")))
    })
    .await
}

fn enumerate_all_contacts() -> Result<Vec<RawMacContact>> {
    autoreleasepool(|_| {
        // First try fetching including `CNContactNoteKey`; if macOS 13+ denies the notes key
        // due to missing `com.apple.developer.contacts.notes` entitlement (code 102), retry
        // cleanly without `CNContactNoteKey`.
        match enumerate_with_keys(true) {
            Ok(contacts) => Ok(contacts),
            Err(ContactsFetchError::NotesEntitlementDenied) => {
                enumerate_with_keys(false).map_err(|err| FolioError::Backend(err.into_message()))
            }
            Err(err) => Err(FolioError::Backend(err.into_message())),
        }
    })
}

enum ContactsFetchError {
    NotesEntitlementDenied,
    Other(String),
}

impl ContactsFetchError {
    fn into_message(self) -> String {
        match self {
            Self::NotesEntitlementDenied => {
                "macOS Contacts notes key requires entitlement".to_string()
            }
            Self::Other(msg) => msg,
        }
    }
}

fn enumerate_with_keys(
    include_notes: bool,
) -> std::result::Result<Vec<RawMacContact>, ContactsFetchError> {
    // SAFETY: All `CNContact*Key` extern statics are immutable `NSString` constants provided by
    // Apple's `Contacts.framework`; `CNContactStore` and `CNContactFetchRequest` are allocated
    // and used strictly within this thread's `autoreleasepool`.
    unsafe {
        let store = CNContactStore::new();
        let mut keys: Vec<&ProtocolObject<dyn CNKeyDescriptor>> = vec![
            ProtocolObject::from_ref(CNContactIdentifierKey),
            ProtocolObject::from_ref(CNContactGivenNameKey),
            ProtocolObject::from_ref(CNContactMiddleNameKey),
            ProtocolObject::from_ref(CNContactFamilyNameKey),
            ProtocolObject::from_ref(CNContactNicknameKey),
            ProtocolObject::from_ref(CNContactOrganizationNameKey),
            ProtocolObject::from_ref(CNContactJobTitleKey),
            ProtocolObject::from_ref(CNContactEmailAddressesKey),
            ProtocolObject::from_ref(CNContactPhoneNumbersKey),
        ];
        if include_notes {
            keys.push(ProtocolObject::from_ref(CNContactNoteKey));
        }

        let keys_array = NSArray::from_slice(&keys);
        let request =
            CNContactFetchRequest::initWithKeysToFetch(CNContactFetchRequest::alloc(), &keys_array);

        let collected: RefCell<Vec<RawMacContact>> = RefCell::new(Vec::new());
        let block = StackBlock::new(|contact_ptr: NonNull<CNContact>, stop_ptr: NonNull<Bool>| {
            let mut list = collected.borrow_mut();
            if list.len() >= MAX_MACOS_CONTACTS {
                // SAFETY: `stop_ptr` is a valid out-pointer provided by `Contacts.framework`.
                unsafe { *stop_ptr.as_ptr() = Bool::YES };
                return;
            }
            // SAFETY: `contact_ptr` is valid for the duration of the enumeration callback.
            let raw = unsafe { extract_raw_contact(contact_ptr.as_ref()) };
            list.push(raw);
            if list.len() >= MAX_MACOS_CONTACTS {
                // SAFETY: `stop_ptr` is a valid out-pointer provided by `Contacts.framework`.
                unsafe { *stop_ptr.as_ptr() = Bool::YES };
            }
        });

        let mut error: Option<Retained<NSError>> = None;
        let ok = store.enumerateContactsWithFetchRequest_error_usingBlock(
            &request,
            Some(&mut error),
            &block,
        );
        if !ok {
            if let Some(err) = error {
                if include_notes && err.code() == CN_ERROR_CODE_UNAUTHORIZED {
                    return Err(ContactsFetchError::NotesEntitlementDenied);
                }
                let desc = sanitize_single_line(&err.localizedDescription().to_string(), 200);
                return Err(ContactsFetchError::Other(format!(
                    "macOS Contacts enumeration failed: {desc}"
                )));
            }
            return Err(ContactsFetchError::Other(
                "macOS Contacts enumeration failed".to_string(),
            ));
        }
        Ok(collected.into_inner())
    }
}

/// # Safety
/// `contact` must be a valid `CNContact` fetched with the standard identity/name/org/email/phone keys.
unsafe fn extract_raw_contact(contact: &CNContact) -> RawMacContact {
    // SAFETY: All accessed keys were requested in `CNContactFetchRequest`, and `note` is guarded
    // by `isKeyAvailable(CNContactNoteKey)` to prevent `CNPropertyNotFetchedException`.
    unsafe {
        let emails = contact
            .emailAddresses()
            .iter()
            .map(|lv| unsafe { lv.value() }.to_string())
            .collect();
        let phones = contact
            .phoneNumbers()
            .iter()
            .map(|lv| unsafe { lv.value().stringValue() }.to_string())
            .collect();
        let note = contact
            .isKeyAvailable(CNContactNoteKey)
            .then(|| unsafe { contact.note() }.to_string());

        RawMacContact {
            identifier: contact.identifier().to_string(),
            given_name: contact.givenName().to_string(),
            middle_name: contact.middleName().to_string(),
            family_name: contact.familyName().to_string(),
            nickname: contact.nickname().to_string(),
            organization: contact.organizationName().to_string(),
            job_title: contact.jobTitle().to_string(),
            emails,
            phones,
            note,
        }
    }
}

fn ensure_readable() -> Result<()> {
    let status = contacts_auth_status();
    if status.is_readable() {
        Ok(())
    } else {
        Err(FolioError::Backend(format!(
            "macOS Contacts access unavailable ({}): grant access in System Settings > Privacy & Security",
            status.doctor_label()
        )))
    }
}

async fn run_blocking<T, F>(stage: &str, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let handle = tokio::task::spawn_blocking(f);
    tokio::time::timeout(CONTACTS_TIMEOUT, handle)
        .await
        .map_err(|_| {
            FolioError::Backend(format!(
                "macOS Contacts {stage} timed out after {}s",
                CONTACTS_TIMEOUT.as_secs()
            ))
        })?
        .map_err(|err| FolioError::Backend(format!("macOS Contacts {stage} failed: {err}")))?
}
