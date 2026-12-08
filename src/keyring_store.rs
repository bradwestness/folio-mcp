//! Cross-platform OS keyring wrapper for manually configured accounts.
//!
//! Uses Linux Secret Service (pure-Rust `zbus` + `crypto-rust`), macOS Keychain,
//! or Windows Credential Manager so passwords never need to be stored in `config.toml`.

use crate::error::{FolioError, Result};
use crate::sanitize::SecretString;

const SERVICE_PREFIX: &str = "folio-mcp";

/// Builds the keyring service identifier for an account service (`imap`, `caldav`, `carddav`).
#[must_use]
pub fn keyring_service(service: &str) -> String {
    format!("{SERVICE_PREFIX}:{service}")
}

/// Retrieves a secret for `(account_id, service)` from the OS keyring.
///
/// Executes on a dedicated OS thread without an attached Tokio runtime context so
/// Linux `keyring` (`secret_service::blocking` / `zbus::blocking`) never triggers a
/// nested-runtime panic when called from inside `#[tokio::main]` or async code.
pub fn get_secret(account_id: &str, service: &str) -> Result<SecretString> {
    let svc = keyring_service(service);
    let account = account_id.to_string();
    let service_name = service.to_string();
    run_on_os_thread(move || {
        let entry = keyring::Entry::new(&svc, &account)
            .map_err(|err| FolioError::Backend(format!("keyring init failed: {err}")))?;
        let password = entry.get_password().map_err(|err| {
            FolioError::Backend(format!(
                "missing keyring secret for account '{account}' ({service_name}): {err}. \
                 Store one with `folio-mcp secret set {account} --service {service_name}`"
            ))
        })?;
        Ok(SecretString::new(password))
    })
}

/// Asynchronous wrapper around [`get_secret`] that avoids blocking Tokio runtime worker threads.
pub async fn get_secret_async(account_id: &str, service: &str) -> Result<SecretString> {
    let account = account_id.to_string();
    let service_name = service.to_string();
    tokio::task::spawn_blocking(move || get_secret(&account, &service_name))
        .await
        .map_err(|err| FolioError::Backend(format!("keyring lookup task failed: {err}")))?
}

/// Stores a secret for `(account_id, service)` in the OS keyring.
pub fn set_secret(account_id: &str, service: &str, secret: &SecretString) -> Result<()> {
    let svc = keyring_service(service);
    let account = account_id.to_string();
    let secret_clone = secret.clone();
    run_on_os_thread(move || {
        let entry = keyring::Entry::new(&svc, &account)
            .map_err(|err| FolioError::Backend(format!("keyring init failed: {err}")))?;
        entry
            .set_password(secret_clone.expose())
            .map_err(|err| FolioError::Backend(format!("failed to save keyring secret: {err}")))
    })
}

/// Deletes a stored secret for `(account_id, service)` from the OS keyring.
pub fn delete_secret(account_id: &str, service: &str) -> Result<()> {
    let svc = keyring_service(service);
    let account = account_id.to_string();
    run_on_os_thread(move || {
        let entry = keyring::Entry::new(&svc, &account)
            .map_err(|err| FolioError::Backend(format!("keyring init failed: {err}")))?;
        entry
            .delete_credential()
            .map_err(|err| FolioError::Backend(format!("failed to delete keyring secret: {err}")))
    })
}

fn run_on_os_thread<T, F>(f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    std::thread::spawn(f)
        .join()
        .map_err(|_| FolioError::Backend("OS keyring worker thread panicked".into()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyring_service_prefixes_namespace() {
        assert_eq!(keyring_service("imap"), "folio-mcp:imap");
        assert_eq!(keyring_service("caldav"), "folio-mcp:caldav");
    }

    #[tokio::test]
    async fn keyring_lookup_inside_tokio_runtime_does_not_panic() {
        // Must return Err(FolioError::Backend) for an absent key instead of panicking with
        // "Cannot start a runtime from within a runtime" on Linux Secret Service.
        let missing = format!("folio-mcp-nonexistent-key-{}", std::process::id());
        assert!(get_secret(&missing, "imap").is_err());
        assert!(get_secret_async(&missing, "imap").await.is_err());
    }
}
