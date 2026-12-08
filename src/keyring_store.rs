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
pub fn get_secret(account_id: &str, service: &str) -> Result<SecretString> {
    let svc = keyring_service(service);
    let entry = keyring::Entry::new(&svc, account_id)
        .map_err(|err| FolioError::Backend(format!("keyring init failed: {err}")))?;
    let password = entry.get_password().map_err(|err| {
        FolioError::Backend(format!(
            "missing keyring secret for account '{account_id}' ({service}): {err}. \
             Store one with `folio-mcp secret set {account_id} --service {service}`"
        ))
    })?;
    Ok(SecretString::new(password))
}

/// Stores a secret for `(account_id, service)` in the OS keyring.
pub fn set_secret(account_id: &str, service: &str, secret: &SecretString) -> Result<()> {
    let svc = keyring_service(service);
    let entry = keyring::Entry::new(&svc, account_id)
        .map_err(|err| FolioError::Backend(format!("keyring init failed: {err}")))?;
    entry
        .set_password(secret.expose())
        .map_err(|err| FolioError::Backend(format!("failed to save keyring secret: {err}")))
}

/// Deletes a stored secret for `(account_id, service)` from the OS keyring.
pub fn delete_secret(account_id: &str, service: &str) -> Result<()> {
    let svc = keyring_service(service);
    let entry = keyring::Entry::new(&svc, account_id)
        .map_err(|err| FolioError::Backend(format!("keyring init failed: {err}")))?;
    entry
        .delete_credential()
        .map_err(|err| FolioError::Backend(format!("failed to delete keyring secret: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyring_service_prefixes_namespace() {
        assert_eq!(keyring_service("imap"), "folio-mcp:imap");
        assert_eq!(keyring_service("caldav"), "folio-mcp:caldav");
    }
}
