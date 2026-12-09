//! Read-only Calendar and Contacts dispatch combining the optional Linux EDS local
//! cache adapter with direct CalDAV/CardDAV fallback.

use chrono::Utc;

use crate::accounts::{AccountManager, DiscoveredAccount};
use crate::caldav;
use crate::carddav;
use crate::eds::sexp::has_eds_calendar_id_prefix;
#[cfg(target_os = "linux")]
use crate::eds::sexp::is_http_calendar_id;
use crate::error::{FolioError, Result};
use crate::model::{CalendarEvent, CalendarSummary, ContactRecord};

impl AccountManager {
    /// Lists calendars for `account_id`, querying the Linux EDS local cache first when
    /// enabled and falling back to direct CalDAV for GOA accounts when EDS is absent.
    pub async fn list_calendars(&self, account_id: &str) -> Result<Vec<CalendarSummary>> {
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => {
                if !summary.capabilities.calendar {
                    return Err(FolioError::UnsupportedCapability {
                        account: summary.id,
                        capability: "calendar",
                    });
                }
                Ok(crate::eds::list_calendars_for_scope(None)
                    .await?
                    .unwrap_or_default())
            }
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => {
                if rec.calendar_disabled {
                    return Err(FolioError::UnsupportedCapability {
                        account: rec.summary.id,
                        capability: "calendar",
                    });
                }
                if self.config().discovery.evolution_data_server {
                    match crate::eds::list_calendars_for_scope(Some(&rec.summary.id)).await {
                        Ok(Some(calendars)) => return Ok(calendars),
                        Ok(None) => {}
                        Err(err) => {
                            if rec.caldav_url.is_none() {
                                return Err(err);
                            }
                            tracing::debug!(
                                "EDS list_calendars unavailable for '{}', falling back to CalDAV: {err}",
                                rec.summary.id
                            );
                        }
                    }
                }
                let ep = crate::accounts::goa::resolve_caldav(&rec).await?;
                caldav::list_calendars(&ep).await
            }
            DiscoveredAccount::Manual(cfg) => {
                let ep = crate::accounts::manual::resolve_manual_caldav(&cfg).await?;
                caldav::list_calendars(&ep).await
            }
        }
    }

    /// Lists calendar events for `account_id`, querying the Linux EDS local cache first
    /// when enabled (unless an explicit `http(s)://` CalDAV URL is passed).
    pub async fn list_events(
        &self,
        account_id: &str,
        calendar_id: Option<&str>,
        start: Option<&str>,
        end: Option<&str>,
        limit: usize,
        max_body_chars: usize,
    ) -> Result<Vec<CalendarEvent>> {
        // Validate the RFC 4791/5545 time window before touching D-Bus or credentials.
        let _ = caldav::resolve_event_query_window(start, end, Utc::now())?;
        let trimmed_cal_id = calendar_id.map(str::trim).filter(|s| !s.is_empty());
        let is_eds_id = trimmed_cal_id.is_some_and(has_eds_calendar_id_prefix);

        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => {
                if !summary.capabilities.calendar {
                    return Err(FolioError::UnsupportedCapability {
                        account: summary.id,
                        capability: "calendar",
                    });
                }
                if trimmed_cal_id.is_some_and(is_http_calendar_id) {
                    return Err(FolioError::InvalidArgument(
                        "eds_local only supports EDS calendar IDs; call list_calendars to inspect valid IDs"
                            .into(),
                    ));
                }
                Ok(crate::eds::list_events_for_scope(
                    None,
                    trimmed_cal_id,
                    start,
                    end,
                    limit,
                    max_body_chars,
                )
                .await?
                .unwrap_or_default())
            }
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => {
                if rec.calendar_disabled {
                    return Err(FolioError::UnsupportedCapability {
                        account: rec.summary.id,
                        capability: "calendar",
                    });
                }
                let try_eds = self.config().discovery.evolution_data_server
                    && !trimmed_cal_id.is_some_and(is_http_calendar_id);
                if try_eds {
                    match crate::eds::list_events_for_scope(
                        Some(&rec.summary.id),
                        trimmed_cal_id,
                        start,
                        end,
                        limit,
                        max_body_chars,
                    )
                    .await
                    {
                        Ok(Some(events)) => return Ok(events),
                        Ok(None) => {}
                        Err(err) => {
                            if is_eds_id
                                || matches!(err, FolioError::InvalidArgument(_))
                                || rec.caldav_url.is_none()
                            {
                                return Err(err);
                            }
                            tracing::debug!(
                                "EDS list_events unavailable for '{}', falling back to CalDAV: {err}",
                                rec.summary.id
                            );
                        }
                    }
                } else if is_eds_id {
                    return Err(FolioError::InvalidArgument(
                        "EDS calendar IDs ('eds:...') require --eds or [discovery] evolution_data_server = true"
                            .into(),
                    ));
                }
                let ep = crate::accounts::goa::resolve_caldav(&rec).await?;
                caldav::list_events(&ep, trimmed_cal_id, start, end, limit, max_body_chars).await
            }
            DiscoveredAccount::Manual(cfg) => {
                if is_eds_id {
                    return Err(FolioError::InvalidArgument(
                        "manual CalDAV accounts do not support 'eds:' calendar IDs".into(),
                    ));
                }
                let ep = crate::accounts::manual::resolve_manual_caldav(&cfg).await?;
                caldav::list_events(&ep, trimmed_cal_id, start, end, limit, max_body_chars).await
            }
        }
    }

    /// Searches contacts for `account_id`, querying the Linux EDS local cache first when
    /// enabled and falling back to direct CardDAV for GOA accounts when EDS is absent.
    pub async fn search_contacts(
        &self,
        account_id: &str,
        query: Option<&str>,
        limit: usize,
        max_note_chars: usize,
    ) -> Result<Vec<ContactRecord>> {
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => {
                if !summary.capabilities.contacts {
                    return Err(FolioError::UnsupportedCapability {
                        account: summary.id,
                        capability: "contacts",
                    });
                }
                Ok(
                    crate::eds::search_contacts_for_scope(None, query, limit, max_note_chars)
                        .await?
                        .unwrap_or_default(),
                )
            }
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => {
                if rec.contacts_disabled {
                    return Err(FolioError::UnsupportedCapability {
                        account: rec.summary.id,
                        capability: "contacts",
                    });
                }
                if self.config().discovery.evolution_data_server {
                    match crate::eds::search_contacts_for_scope(
                        Some(&rec.summary.id),
                        query,
                        limit,
                        max_note_chars,
                    )
                    .await
                    {
                        Ok(Some(contacts)) => return Ok(contacts),
                        Ok(None) => {}
                        Err(err) => {
                            if rec.carddav_url.is_none() {
                                return Err(err);
                            }
                            tracing::debug!(
                                "EDS search_contacts unavailable for '{}', falling back to CardDAV: {err}",
                                rec.summary.id
                            );
                        }
                    }
                }
                let ep = crate::accounts::goa::resolve_carddav(&rec).await?;
                carddav::search_contacts(&ep, query, limit, max_note_chars).await
            }
            DiscoveredAccount::Manual(cfg) => {
                let ep = crate::accounts::manual::resolve_manual_carddav(&cfg).await?;
                carddav::search_contacts(&ep, query, limit, max_note_chars).await
            }
        }
    }

    /// Looks up a single contact by UID or exact email for `account_id`, querying the Linux
    /// EDS local cache first when enabled.
    pub async fn get_contact(
        &self,
        account_id: &str,
        contact_id: &str,
        max_note_chars: usize,
    ) -> Result<ContactRecord> {
        if contact_id.trim().is_empty() {
            return Err(FolioError::InvalidArgument(
                "contact_id must not be empty".into(),
            ));
        }
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => {
                if !summary.capabilities.contacts {
                    return Err(FolioError::UnsupportedCapability {
                        account: summary.id,
                        capability: "contacts",
                    });
                }
                crate::eds::get_contact_for_scope(None, contact_id, max_note_chars)
                    .await?
                    .ok_or_else(|| {
                        FolioError::InvalidArgument(format!("contact '{contact_id}' not found"))
                    })
            }
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => {
                if rec.contacts_disabled {
                    return Err(FolioError::UnsupportedCapability {
                        account: rec.summary.id,
                        capability: "contacts",
                    });
                }
                if self.config().discovery.evolution_data_server {
                    match crate::eds::get_contact_for_scope(
                        Some(&rec.summary.id),
                        contact_id,
                        max_note_chars,
                    )
                    .await
                    {
                        Ok(Some(contact)) => return Ok(contact),
                        Ok(None) => {}
                        Err(err) => {
                            if matches!(err, FolioError::InvalidArgument(_))
                                || rec.carddav_url.is_none()
                            {
                                return Err(err);
                            }
                            tracing::debug!(
                                "EDS get_contact unavailable for '{}', falling back to CardDAV: {err}",
                                rec.summary.id
                            );
                        }
                    }
                }
                let ep = crate::accounts::goa::resolve_carddav(&rec).await?;
                carddav::get_contact(&ep, contact_id, max_note_chars).await
            }
            DiscoveredAccount::Manual(cfg) => {
                let ep = crate::accounts::manual::resolve_manual_carddav(&cfg).await?;
                carddav::get_contact(&ep, contact_id, max_note_chars).await
            }
        }
    }
}
