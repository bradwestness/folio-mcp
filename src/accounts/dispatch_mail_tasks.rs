//! Read-only Mail and Tasks dispatch combining native macOS backends (`Mail.app` and
//! `EventKit` Reminders) with universal IMAP, Google Tasks, and CalDAV `VTODO`.

use crate::accounts::{AccountManager, DiscoveredAccount};
use crate::error::{FolioError, Result};
use crate::macos::has_ek_id_prefix;
use crate::mail;
use crate::mail::mime::MailSearchQuery;
use crate::model::{MailboxSummary, MessageDetail, MessageSummary, TaskItem, TaskListSummary};
use crate::tasks;
use crate::windows::has_olk_id_prefix;

impl AccountManager {
    /// Lists mail folders/mailboxes for `account_id` (IMAP or read-only macOS `Mail.app`).
    pub async fn list_mailboxes(&self, account_id: &str) -> Result<Vec<MailboxSummary>> {
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosMailApp(_) => {
                let store = crate::macos::mail_app::MailAppStore::discover_default()?;
                store.list_mailboxes().await
            }
            #[cfg(target_os = "windows")]
            DiscoveredAccount::WindowsOutlook(_) => crate::windows::outlook::list_mailboxes().await,
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosNative(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "mail",
            }),
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "mail",
            }),
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => {
                let ep = crate::accounts::goa::resolve_imap(&rec).await?;
                mail::list_mailboxes(&ep).await
            }
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Kde(rec) => {
                let ep = crate::kde::resolve_imap(&rec).await?;
                mail::list_mailboxes(&ep).await
            }
            DiscoveredAccount::Manual(cfg) => {
                let ep = crate::accounts::manual::resolve_manual_imap(&cfg).await?;
                mail::list_mailboxes(&ep).await
            }
        }
    }

    /// Searches email messages for `account_id` (strictly read-only).
    pub async fn search_messages(
        &self,
        account_id: &str,
        query: &MailSearchQuery,
        limit: usize,
    ) -> Result<Vec<MessageSummary>> {
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosMailApp(_) => {
                let store = crate::macos::mail_app::MailAppStore::discover_default()?;
                store.search_messages(query, limit).await
            }
            #[cfg(target_os = "windows")]
            DiscoveredAccount::WindowsOutlook(_) => {
                crate::windows::outlook::search_messages(query, limit).await
            }
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosNative(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "mail",
            }),
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "mail",
            }),
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => {
                let ep = crate::accounts::goa::resolve_imap(&rec).await?;
                mail::search_messages(&ep, query, limit).await
            }
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Kde(rec) => {
                let ep = crate::kde::resolve_imap(&rec).await?;
                mail::search_messages(&ep, query, limit).await
            }
            DiscoveredAccount::Manual(cfg) => {
                let ep = crate::accounts::manual::resolve_manual_imap(&cfg).await?;
                mail::search_messages(&ep, query, limit).await
            }
        }
    }

    /// Reads a single email message by UID for `account_id` (strictly read-only).
    pub async fn read_message(
        &self,
        account_id: &str,
        mailbox: &str,
        uid: u32,
        max_body_chars: usize,
    ) -> Result<MessageDetail> {
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosMailApp(_) => {
                let store = crate::macos::mail_app::MailAppStore::discover_default()?;
                store.read_message(mailbox, uid, max_body_chars).await
            }
            #[cfg(target_os = "windows")]
            DiscoveredAccount::WindowsOutlook(_) => {
                crate::windows::outlook::read_message(mailbox, uid, max_body_chars).await
            }
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosNative(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "mail",
            }),
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "mail",
            }),
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => {
                let ep = crate::accounts::goa::resolve_imap(&rec).await?;
                mail::read_message(&ep, mailbox, uid, max_body_chars).await
            }
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Kde(rec) => {
                let ep = crate::kde::resolve_imap(&rec).await?;
                mail::read_message(&ep, mailbox, uid, max_body_chars).await
            }
            DiscoveredAccount::Manual(cfg) => {
                let ep = crate::accounts::manual::resolve_manual_imap(&cfg).await?;
                mail::read_message(&ep, mailbox, uid, max_body_chars).await
            }
        }
    }

    /// Reads an email thread by `thread_id` for `account_id` (strictly read-only).
    pub async fn read_thread(
        &self,
        account_id: &str,
        mailbox: &str,
        thread_id: &str,
        limit: usize,
        max_body_chars: usize,
    ) -> Result<Vec<MessageDetail>> {
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosMailApp(_) => {
                let store = crate::macos::mail_app::MailAppStore::discover_default()?;
                store.read_thread(thread_id, limit, max_body_chars).await
            }
            #[cfg(target_os = "windows")]
            DiscoveredAccount::WindowsOutlook(_) => {
                crate::windows::outlook::read_thread(mailbox, thread_id, limit, max_body_chars)
                    .await
            }
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosNative(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "mail",
            }),
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "mail",
            }),
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => {
                let ep = crate::accounts::goa::resolve_imap(&rec).await?;
                mail::read_thread(&ep, mailbox, thread_id, limit, max_body_chars).await
            }
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Kde(rec) => {
                let ep = crate::kde::resolve_imap(&rec).await?;
                mail::read_thread(&ep, mailbox, thread_id, limit, max_body_chars).await
            }
            DiscoveredAccount::Manual(cfg) => {
                let ep = crate::accounts::manual::resolve_manual_imap(&cfg).await?;
                mail::read_thread(&ep, mailbox, thread_id, limit, max_body_chars).await
            }
        }
    }

    /// Lists task/reminder lists for `account_id` (`EventKit` Reminders, Google Tasks, or CalDAV).
    pub async fn list_task_lists(&self, account_id: &str) -> Result<Vec<TaskListSummary>> {
        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosNative(summary) => {
                if !summary.capabilities.tasks {
                    return Err(FolioError::UnsupportedCapability {
                        account: summary.id,
                        capability: "tasks",
                    });
                }
                crate::macos::eventkit::list_task_lists().await
            }
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosMailApp(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "tasks",
            }),
            #[cfg(target_os = "windows")]
            DiscoveredAccount::WindowsOutlook(_) => {
                crate::windows::outlook::list_task_lists().await
            }
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "tasks",
            }),
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => {
                let (ep, is_google) = crate::accounts::goa::resolve_tasks(&rec).await?;
                tasks::list_task_lists(&ep, is_google).await
            }
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Kde(rec) => {
                let (ep, is_google) = crate::kde::resolve_tasks(&rec).await?;
                tasks::list_task_lists(&ep, is_google).await
            }
            DiscoveredAccount::Manual(cfg) => {
                let ep = crate::accounts::manual::resolve_manual_caldav(&cfg).await?;
                tasks::list_task_lists(&ep, false).await
            }
        }
    }

    /// Lists tasks/reminders for `account_id`.
    pub async fn list_tasks(
        &self,
        account_id: &str,
        list_id: Option<&str>,
        include_completed: bool,
        limit: usize,
        max_body_chars: usize,
    ) -> Result<Vec<TaskItem>> {
        let trimmed_list_id = list_id.map(str::trim).filter(|s| !s.is_empty());
        let is_ek_id = trimmed_list_id.is_some_and(has_ek_id_prefix);
        let is_olk_id = trimmed_list_id.is_some_and(has_olk_id_prefix);

        let account = self.find_account(account_id).await?;
        match account {
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosNative(summary) => {
                if !summary.capabilities.tasks {
                    return Err(FolioError::UnsupportedCapability {
                        account: summary.id,
                        capability: "tasks",
                    });
                }
                if is_olk_id {
                    return Err(FolioError::InvalidArgument(
                        "macos_native does not support 'olk:' task list IDs".into(),
                    ));
                }
                crate::macos::eventkit::list_tasks(
                    trimmed_list_id,
                    include_completed,
                    limit,
                    max_body_chars,
                )
                .await
            }
            #[cfg(target_os = "macos")]
            DiscoveredAccount::MacosMailApp(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "tasks",
            }),
            #[cfg(target_os = "windows")]
            DiscoveredAccount::WindowsOutlook(_) => {
                if is_ek_id {
                    return Err(FolioError::InvalidArgument(
                        "windows_outlook does not support 'ek:' task list IDs".into(),
                    ));
                }
                crate::windows::outlook::list_tasks(
                    trimmed_list_id,
                    include_completed,
                    limit,
                    max_body_chars,
                )
                .await
            }
            #[cfg(target_os = "linux")]
            DiscoveredAccount::EdsLocal(summary) => Err(FolioError::UnsupportedCapability {
                account: summary.id,
                capability: "tasks",
            }),
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Goa(rec) => {
                reject_native_task_list_id("GOA", is_ek_id, is_olk_id)?;
                let (ep, is_google) = crate::accounts::goa::resolve_tasks(&rec).await?;
                tasks::list_tasks(
                    &ep,
                    is_google,
                    trimmed_list_id,
                    include_completed,
                    limit,
                    max_body_chars,
                )
                .await
            }
            #[cfg(target_os = "linux")]
            DiscoveredAccount::Kde(rec) => {
                reject_native_task_list_id("KDE", is_ek_id, is_olk_id)?;
                let (ep, is_google) = crate::kde::resolve_tasks(&rec).await?;
                tasks::list_tasks(
                    &ep,
                    is_google,
                    trimmed_list_id,
                    include_completed,
                    limit,
                    max_body_chars,
                )
                .await
            }
            DiscoveredAccount::Manual(cfg) => {
                reject_native_task_list_id("manual CalDAV", is_ek_id, is_olk_id)?;
                let ep = crate::accounts::manual::resolve_manual_caldav(&cfg).await?;
                tasks::list_tasks(
                    &ep,
                    false,
                    trimmed_list_id,
                    include_completed,
                    limit,
                    max_body_chars,
                )
                .await
            }
        }
    }
}

fn reject_native_task_list_id(label: &str, is_ek_id: bool, is_olk_id: bool) -> Result<()> {
    if is_ek_id {
        return Err(FolioError::InvalidArgument(format!(
            "{label} accounts do not support 'ek:' task list IDs"
        )));
    }
    if is_olk_id {
        return Err(FolioError::InvalidArgument(format!(
            "{label} accounts do not support 'olk:' task list IDs"
        )));
    }
    Ok(())
}
