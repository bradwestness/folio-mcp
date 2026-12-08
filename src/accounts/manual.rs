//! Manual `config.toml` account summary and OS-keyring endpoint resolution.

use crate::accounts::validate_dav_base_url;
use crate::config::ManualAccountConfig;
use crate::error::{FolioError, Result};
use crate::keyring_store;
use crate::model::{
    AccountCapabilities, AccountSource, AccountSummary, AuthMethod, HttpEndpoint, ImapEndpoint,
    SmtpEndpoint,
};

pub(crate) fn manual_summary(cfg: &ManualAccountConfig) -> AccountSummary {
    AccountSummary {
        id: cfg.id.clone(),
        name: cfg.name.clone(),
        provider: "manual".to_string(),
        email: cfg.email.clone(),
        source: AccountSource::ManualConfig,
        attention_needed: false,
        capabilities: AccountCapabilities {
            mail: cfg.imap_host.is_some(),
            calendar: cfg.caldav_url.is_some(),
            contacts: cfg.carddav_url.is_some(),
            tasks: cfg.caldav_url.is_some(),
        },
    }
}

pub(crate) async fn resolve_manual_imap(cfg: &ManualAccountConfig) -> Result<ImapEndpoint> {
    let host = cfg
        .imap_host
        .clone()
        .ok_or_else(|| FolioError::UnsupportedCapability {
            account: cfg.id.clone(),
            capability: "mail",
        })?;
    let username = cfg
        .imap_username
        .clone()
        .or_else(|| cfg.email.clone())
        .ok_or_else(|| {
            FolioError::Config(format!(
                "manual account '{}' needs `imap_username` or `email`",
                cfg.id
            ))
        })?;
    let password = keyring_store::get_secret_async(&cfg.id, "imap").await?;
    Ok(ImapEndpoint {
        host,
        port: cfg.imap_port,
        use_tls: cfg.imap_port != 143,
        auth: AuthMethod::Password { username, password },
    })
}

pub(crate) async fn resolve_manual_smtp(cfg: &ManualAccountConfig) -> Result<SmtpEndpoint> {
    let host = cfg
        .smtp_host
        .clone()
        .ok_or_else(|| FolioError::UnsupportedCapability {
            account: cfg.id.clone(),
            capability: "smtp",
        })?;
    let username = cfg
        .smtp_username
        .clone()
        .or_else(|| cfg.imap_username.clone())
        .or_else(|| cfg.email.clone())
        .ok_or_else(|| {
            FolioError::Config(format!(
                "manual account '{}' needs `smtp_username` or `email`",
                cfg.id
            ))
        })?;
    let from_address = cfg.email.clone().unwrap_or_else(|| username.clone());
    let password =
        keyring_store::get_secret_with_fallbacks_async(&cfg.id, &["smtp", "imap"]).await?;
    Ok(SmtpEndpoint {
        host,
        port: cfg.smtp_port,
        use_implicit_tls: cfg.smtp_port == 465,
        from_address,
        auth: AuthMethod::Password { username, password },
    })
}

pub(crate) async fn resolve_manual_caldav(cfg: &ManualAccountConfig) -> Result<HttpEndpoint> {
    let raw_url = cfg
        .caldav_url
        .as_deref()
        .ok_or_else(|| FolioError::UnsupportedCapability {
            account: cfg.id.clone(),
            capability: "calendar",
        })?;
    let base_url = validate_dav_base_url(raw_url)?;
    let username = cfg
        .caldav_username
        .clone()
        .or_else(|| cfg.imap_username.clone())
        .or_else(|| cfg.email.clone())
        .ok_or_else(|| {
            FolioError::Config(format!(
                "manual account '{}' needs `caldav_username` or `email`",
                cfg.id
            ))
        })?;
    let password =
        keyring_store::get_secret_with_fallbacks_async(&cfg.id, &["caldav", "imap"]).await?;
    Ok(HttpEndpoint {
        base_url,
        auth: AuthMethod::Password { username, password },
    })
}

pub(crate) async fn resolve_manual_carddav(cfg: &ManualAccountConfig) -> Result<HttpEndpoint> {
    let raw_url = cfg
        .carddav_url
        .as_deref()
        .ok_or_else(|| FolioError::UnsupportedCapability {
            account: cfg.id.clone(),
            capability: "contacts",
        })?;
    let base_url = validate_dav_base_url(raw_url)?;
    let username = cfg
        .carddav_username
        .clone()
        .or_else(|| cfg.caldav_username.clone())
        .or_else(|| cfg.imap_username.clone())
        .or_else(|| cfg.email.clone())
        .ok_or_else(|| {
            FolioError::Config(format!(
                "manual account '{}' needs `carddav_username` or `email`",
                cfg.id
            ))
        })?;
    let password =
        keyring_store::get_secret_with_fallbacks_async(&cfg.id, &["carddav", "caldav", "imap"])
            .await?;
    Ok(HttpEndpoint {
        base_url,
        auth: AuthMethod::Password { username, password },
    })
}
