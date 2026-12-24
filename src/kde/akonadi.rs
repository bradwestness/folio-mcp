//! Pure-Rust discovery parser for KDE Akonadi resource `KConfig` files
//! (`akonadi_imap_resource_*rc`, `akonadi_davgroupware_resource_*rc`, and `mailtransports`).

use std::path::Path;

use crate::accounts::validate_dav_base_url;
use crate::kde::kconfig::{KConfigFile, split_kconfig_list};
use crate::kde::mailtransport::{
    MailTransport, is_loopback_host, load_mail_transports, match_mail_transport,
};
use crate::kde::{KWalletKeySpec, KdeAccountRecord, KdeAuthSource, KdeSmtpConfig};
use crate::model::{AccountCapabilities, AccountSource, AccountSummary};
use crate::sanitize::sanitize_single_line;

/// Maximum number of Akonadi resource config files inspected in `$XDG_CONFIG_HOME`.
const MAX_AKONADI_CONFIG_FILES: usize = 128;
/// Maximum number of `KWallet` candidate keys collected for a single Akonadi DAV resource.
const MAX_DAV_WALLET_KEYS: usize = 32;

/// Discovers KDE Akonadi IMAP and DAV Groupware resources from a `KConfig` directory
/// (typically `~/.config/`). Missing directories yield an empty list cleanly.
#[must_use]
pub fn discover_akonadi_from_dir(config_dir: &Path) -> Vec<KdeAccountRecord> {
    let Ok(entries) = std::fs::read_dir(config_dir) else {
        return Vec::new();
    };

    let transports = load_mail_transports(config_dir);
    let mut filenames: Vec<String> = entries
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| is_supported_akonadi_rc(name))
        .collect();
    filenames.sort();
    filenames.truncate(MAX_AKONADI_CONFIG_FILES);

    let mut records = Vec::new();
    for filename in filenames {
        let path = config_dir.join(&filename);
        let Ok(kcfg) = KConfigFile::load_bounded(&path, config_dir) else {
            continue;
        };
        let resource_id = filename.trim_end_matches("rc");
        if filename.starts_with("akonadi_imap_resource_") {
            if let Some(rec) = parse_imap_resource(resource_id, &filename, &kcfg, &transports) {
                records.push(rec);
            }
        } else if filename.starts_with("akonadi_davgroupware_resource_")
            && let Some(rec) = parse_dav_resource(resource_id, &filename, &kcfg)
        {
            records.push(rec);
        }
    }

    records.sort_by(|a, b| a.summary.id.cmp(&b.summary.id));
    records
}

fn is_supported_akonadi_rc(filename: &str) -> bool {
    filename.ends_with("rc")
        && (filename.starts_with("akonadi_imap_resource_")
            || filename.starts_with("akonadi_davgroupware_resource_"))
}

fn parse_imap_resource(
    resource_id: &str,
    filename: &str,
    kcfg: &KConfigFile,
    transports: &[MailTransport],
) -> Option<KdeAccountRecord> {
    if kcfg.get_bool("General", "Enabled") == Some(false) {
        return None;
    }
    let host = kcfg
        .get("network", "ImapServer")
        .map(|s| sanitize_single_line(s, 256))
        .filter(|s| !s.is_empty())?;
    let safety = kcfg.get("network", "Safety").map_or("SSL", str::trim);
    // Fail closed on unencrypted remote IMAP (`Safety=None` on non-loopback hosts).
    if safety.eq_ignore_ascii_case("None") && !is_loopback_host(&host) {
        return None;
    }
    let is_implicit_tls = safety.eq_ignore_ascii_case("SSL") || safety.eq_ignore_ascii_case("TLS");
    let use_tls = is_implicit_tls;
    let default_port = if is_implicit_tls { 993 } else { 143 };
    let port = kcfg
        .get("network", "ImapPort")
        .and_then(|p| p.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(default_port);

    let username = kcfg
        .get("network", "UserName")
        .map(|s| sanitize_single_line(s, 256))
        .filter(|s| !s.is_empty());
    let email = username.clone().filter(|u| u.contains('@'));

    let raw_name = kcfg
        .get("network", "AccountName")
        .or_else(|| kcfg.get("General", "Name"))
        .or_else(|| kcfg.get("Account", "Name"))
        .map(|s| sanitize_single_line(s, 256))
        .filter(|s| !s.is_empty());
    let name = match (raw_name, &email) {
        (Some(label), _) => format!("{label} [Akonadi]"),
        (None, Some(addr)) => format!("IMAP ({addr}) [Akonadi]"),
        (None, None) => format!("IMAP ({host}) [Akonadi]"),
    };

    let matched_smtp = match_mail_transport(transports, username.as_deref(), &host);
    let smtp_wallet = matched_smtp.as_ref().map(|t| KWalletKeySpec {
        folders: vec!["mailtransport".into(), "Passwords".into()],
        keys: vec![t.transport_id.clone()],
    });
    let smtp = matched_smtp.map(|t| KdeSmtpConfig {
        host: t.host,
        port: t.port,
        use_implicit_tls: t.use_implicit_tls,
        username: t.user.or_else(|| username.clone()),
    });

    let wallet_spec = KWalletKeySpec {
        folders: vec!["imap".into(), "Passwords".into()],
        keys: vec![filename.to_string(), resource_id.to_string()],
    };

    Some(KdeAccountRecord {
        summary: AccountSummary {
            id: sanitize_single_line(resource_id, 128),
            name: sanitize_single_line(&name, 256),
            provider: "akonadi_imap".to_string(),
            email,
            source: AccountSource::KdeAkonadi,
            attention_needed: false,
            capabilities: AccountCapabilities {
                mail: true,
                calendar: false,
                contacts: false,
                tasks: false,
            },
        },
        auth_source: KdeAuthSource::KWallet {
            primary: wallet_spec,
            smtp: smtp_wallet,
        },
        imap_host: Some(host),
        imap_port: port,
        imap_use_tls: use_tls,
        imap_username: username,
        smtp,
        caldav_url: None,
        carddav_url: None,
        dav_username: None,
        google_tasks_enabled: false,
    })
}

fn parse_dav_resource(
    resource_id: &str,
    filename: &str,
    kcfg: &KConfigFile,
) -> Option<KdeAccountRecord> {
    if kcfg.get_bool("General", "Enabled") == Some(false) {
        return None;
    }
    let raw_urls = kcfg
        .get("General", "remoteUrls")
        .or_else(|| kcfg.get("Settings", "remoteUrls"))?;

    let mut caldav_url: Option<String> = None;
    let mut carddav_url: Option<String> = None;
    let mut extra_wallet_keys = Vec::new();
    let max_url_keys = MAX_DAV_WALLET_KEYS.saturating_sub(2);

    for entry in split_kconfig_list(raw_urls) {
        let (proto_hint, raw_url) = parse_dav_entry(&entry);
        let Ok(valid_url) = validate_dav_base_url(raw_url) else {
            continue;
        };
        let key = format!("{resource_id},{valid_url}");
        if extra_wallet_keys.len() < max_url_keys && !extra_wallet_keys.contains(&key) {
            extra_wallet_keys.push(key);
        }
        match proto_hint {
            DavHint::CalDav => {
                caldav_url.get_or_insert(valid_url);
            }
            DavHint::CardDav => {
                carddav_url.get_or_insert(valid_url);
            }
            DavHint::Both => {
                caldav_url.get_or_insert_with(|| valid_url.clone());
                carddav_url.get_or_insert(valid_url);
            }
        }
    }

    if caldav_url.is_none() && carddav_url.is_none() {
        return None;
    }

    let mut wallet_keys = Vec::new();
    for chosen in [&caldav_url, &carddav_url].into_iter().flatten() {
        let key = format!("{resource_id},{chosen}");
        if !wallet_keys.contains(&key) {
            wallet_keys.push(key);
        }
    }
    for key in extra_wallet_keys {
        if wallet_keys.len() >= max_url_keys {
            break;
        }
        if !wallet_keys.contains(&key) {
            wallet_keys.push(key);
        }
    }
    wallet_keys.push(filename.to_string());
    wallet_keys.push(resource_id.to_string());

    let username = kcfg
        .get("General", "defaultUsername")
        .or_else(|| kcfg.get("Settings", "defaultUsername"))
        .map(|s| sanitize_single_line(s, 256))
        .filter(|s| !s.is_empty());
    let email = username.clone().filter(|u| u.contains('@'));
    let display = kcfg
        .get("General", "displayName")
        .or_else(|| kcfg.get("Settings", "displayName"))
        .map(|s| sanitize_single_line(s, 256))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| resource_id.to_string());

    Some(KdeAccountRecord {
        summary: AccountSummary {
            id: sanitize_single_line(resource_id, 128),
            name: sanitize_single_line(&format!("{display} [Akonadi DAV]"), 256),
            provider: "akonadi_dav".to_string(),
            email,
            source: AccountSource::KdeAkonadi,
            attention_needed: false,
            capabilities: AccountCapabilities {
                mail: false,
                calendar: caldav_url.is_some(),
                contacts: carddav_url.is_some(),
                tasks: caldav_url.is_some(),
            },
        },
        auth_source: KdeAuthSource::KWallet {
            primary: KWalletKeySpec {
                folders: vec!["akonadi_davgroupware_resource".into(), "Passwords".into()],
                keys: wallet_keys,
            },
            smtp: None,
        },
        imap_host: None,
        imap_port: 993,
        imap_use_tls: true,
        imap_username: None,
        smtp: None,
        caldav_url,
        carddav_url,
        dav_username: username,
        google_tasks_enabled: false,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DavHint {
    CalDav,
    CardDav,
    Both,
}

fn parse_dav_entry(entry: &str) -> (DavHint, &str) {
    let trimmed = entry.trim();
    // Akonadi stores entries as `$protocol$|$url$` or `CalDav|https://...` or bare `https://...`.
    if let Some((prefix, url)) = trimmed.split_once('|') {
        let p = prefix.trim().trim_matches('$').to_ascii_lowercase();
        let hint = if p.contains("caldav") {
            DavHint::CalDav
        } else if p.contains("carddav") {
            DavHint::CardDav
        } else {
            DavHint::Both
        };
        return (hint, url.trim());
    }
    (DavHint::Both, trimmed)
}
