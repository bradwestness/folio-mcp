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
use crate::macos::has_ek_id_prefix;
use crate::model::{CalendarEvent, CalendarSummary, ContactRecord};
use crate::windows::has_olk_id_prefix;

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
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Kde(rec) => {
                let ep = crate::kde::resolve_caldav(&rec).await?;
                caldav::list_calendars(&ep).await
            }
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosNative(summary) => {
                if !summary.capabilities.calendar {
                    return Err(FolioError::UnsupportedCapability {
                        account: summary.id,
                        capability: "calendar",
                    });
                }
                crate::macos::eventkit::list_calendars().await
            }
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosMailApp(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "calendar",
            }),
            #[cfg(target_os = "windows")]
            DiscoveredAccount::WindowsOutlook(_) => crate::windows::outlook::list_calendars().await,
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
        let is_ek_id = trimmed_cal_id.is_some_and(has_ek_id_prefix);
        let is_olk_id = trimmed_cal_id.is_some_and(has_olk_id_prefix);

        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => {
                list_eds_local_events(
                    summary,
                    trimmed_cal_id,
                    is_ek_id,
                    is_olk_id,
                    start,
                    end,
                    limit,
                    max_body_chars,
                )
                .await
            }
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => {
                self.list_goa_events(
                    &rec,
                    trimmed_cal_id,
                    is_eds_id,
                    is_ek_id,
                    is_olk_id,
                    start,
                    end,
                    limit,
                    max_body_chars,
                )
                .await
            }
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Kde(rec) => {
                reject_caldav_native_cal_id("KDE", is_eds_id, is_ek_id, is_olk_id)?;
                let ep = crate::kde::resolve_caldav(&rec).await?;
                caldav::list_events(&ep, trimmed_cal_id, start, end, limit, max_body_chars).await
            }
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosNative(summary) => {
                if !summary.capabilities.calendar {
                    return Err(FolioError::UnsupportedCapability {
                        account: summary.id,
                        capability: "calendar",
                    });
                }
                if is_eds_id || is_olk_id {
                    return Err(FolioError::InvalidArgument(
                        "macos_native only supports 'ek:' calendar IDs".into(),
                    ));
                }
                crate::macos::eventkit::list_events(
                    trimmed_cal_id,
                    start,
                    end,
                    limit,
                    max_body_chars,
                )
                .await
            }
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosMailApp(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "calendar",
            }),
            #[cfg(target_os = "windows")]
            DiscoveredAccount::WindowsOutlook(_) => {
                if is_eds_id || is_ek_id {
                    return Err(FolioError::InvalidArgument(
                        "windows_outlook only supports 'olk:' calendar IDs".into(),
                    ));
                }
                crate::windows::outlook::list_events(
                    trimmed_cal_id,
                    start,
                    end,
                    limit,
                    max_body_chars,
                )
                .await
            }
            DiscoveredAccount::Manual(cfg) => {
                reject_caldav_native_cal_id("manual", is_eds_id, is_ek_id, is_olk_id)?;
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
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Kde(rec) => {
                let ep = crate::kde::resolve_carddav(&rec).await?;
                carddav::search_contacts(&ep, query, limit, max_note_chars).await
            }
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosNative(summary) => {
                if !summary.capabilities.contacts {
                    return Err(FolioError::UnsupportedCapability {
                        account: summary.id,
                        capability: "contacts",
                    });
                }
                crate::macos::contacts::search_contacts(query, limit, max_note_chars).await
            }
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosMailApp(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "contacts",
            }),
            #[cfg(target_os = "windows")]
            DiscoveredAccount::WindowsOutlook(_) => {
                crate::windows::outlook::search_contacts(query, limit, max_note_chars).await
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
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Kde(rec) => {
                let ep = crate::kde::resolve_carddav(&rec).await?;
                carddav::get_contact(&ep, contact_id, max_note_chars).await
            }
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosNative(summary) => {
                if !summary.capabilities.contacts {
                    return Err(FolioError::UnsupportedCapability {
                        account: summary.id,
                        capability: "contacts",
                    });
                }
                crate::macos::contacts::get_contact(contact_id, max_note_chars).await
            }
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosMailApp(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "contacts",
            }),
            #[cfg(target_os = "windows")]
            DiscoveredAccount::WindowsOutlook(_) => {
                crate::windows::outlook::get_contact(contact_id, max_note_chars).await
            }
            DiscoveredAccount::Manual(cfg) => {
                let ep = crate::accounts::manual::resolve_manual_carddav(&cfg).await?;
                carddav::get_contact(&ep, contact_id, max_note_chars).await
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    async fn list_goa_events(
        &self,
        rec: &crate::accounts::goa::GoaAccountRecord,
        trimmed_cal_id: Option<&str>,
        is_eds_id: bool,
        is_ek_id: bool,
        is_olk_id: bool,
        start: Option<&str>,
        end: Option<&str>,
        limit: usize,
        max_body_chars: usize,
    ) -> Result<Vec<CalendarEvent>> {
        if rec.calendar_disabled {
            return Err(FolioError::UnsupportedCapability {
                account: rec.summary.id.clone(),
                capability: "calendar",
            });
        }
        if is_ek_id {
            return Err(FolioError::InvalidArgument(
                "'ek:' calendar IDs are only supported on macos_native".into(),
            ));
        }
        if is_olk_id {
            return Err(FolioError::InvalidArgument(
                "'olk:' calendar IDs are only supported on windows_outlook".into(),
            ));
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
        let ep = crate::accounts::goa::resolve_caldav(rec).await?;
        caldav::list_events(&ep, trimmed_cal_id, start, end, limit, max_body_chars).await
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn list_eds_local_events(
    summary: crate::model::AccountSummary,
    trimmed_cal_id: Option<&str>,
    is_ek_id: bool,
    is_olk_id: bool,
    start: Option<&str>,
    end: Option<&str>,
    limit: usize,
    max_body_chars: usize,
) -> Result<Vec<CalendarEvent>> {
    if !summary.capabilities.calendar {
        return Err(FolioError::UnsupportedCapability {
            account: summary.id,
            capability: "calendar",
        });
    }
    if trimmed_cal_id.is_some_and(is_http_calendar_id) || is_ek_id || is_olk_id {
        return Err(FolioError::InvalidArgument(
            "eds_local only supports EDS calendar IDs; call list_calendars to inspect valid IDs"
                .into(),
        ));
    }
    Ok(
        crate::eds::list_events_for_scope(None, trimmed_cal_id, start, end, limit, max_body_chars)
            .await?
            .unwrap_or_default(),
    )
}

fn reject_caldav_native_cal_id(
    label: &str,
    is_eds_id: bool,
    is_ek_id: bool,
    is_olk_id: bool,
) -> Result<()> {
    for (flag, prefix) in [(is_eds_id, "eds:"), (is_ek_id, "ek:"), (is_olk_id, "olk:")] {
        if flag {
            return Err(FolioError::InvalidArgument(format!(
                "{label} CalDAV accounts do not support '{prefix}' calendar IDs"
            )));
        }
    }
    Ok(())
}
