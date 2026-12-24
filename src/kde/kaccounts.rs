//! Pure-Rust read-only reader for KDE `KAccounts` (`libaccounts-glib` SQLite `accounts.db`).
//!
//! Opens `~/.config/libaccounts-glib/accounts.db` strictly with `SQLITE_OPEN_READ_ONLY`
//! and `PRAGMA query_only = ON`, tolerates both full (`Accounts`, `Services`, `Enabled`,
//! and `Settings`) and minimal (`Accounts` and `Settings`) schemas, and maps enabled
//! accounts to standard IMAP, SMTP, CalDAV, CardDAV, and Google Tasks endpoints.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};

use crate::accounts::validate_dav_base_url;
use crate::error::{FolioError, Result};
use crate::kde::{
    KdeAccountRecord, KdeAuthSource, KdeSmtpConfig, SignonSpec, default_kde_config_dir,
    split_host_port,
};
use crate::model::{AccountCapabilities, AccountSource, AccountSummary};
use crate::sanitize::sanitize_single_line;

const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_KACCOUNTS: usize = 128;
const MAX_SETTINGS_PER_ACCOUNT: usize = 256;

/// Returns the default `libaccounts-glib` SQLite path (`$XDG_CONFIG_HOME/libaccounts-glib/accounts.db`).
#[must_use]
pub fn default_kaccounts_db_path() -> Option<PathBuf> {
    default_kde_config_dir().map(|dir| dir.join("libaccounts-glib").join("accounts.db"))
}

/// Discovers enabled KDE `KAccounts` from an `accounts.db` SQLite file (read-only).
///
/// Returns `Ok(Vec::new())` when the database file does not exist.
pub fn discover_kaccounts_from_db(db_path: &Path) -> Result<Vec<KdeAccountRecord>> {
    match std::fs::symlink_metadata(db_path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(FolioError::Config(format!(
                    "KAccounts database path is not a regular file: {}",
                    db_path.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(FolioError::Backend(format!(
                "cannot access KAccounts database {}: {err}",
                db_path.display()
            )));
        }
    }

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(db_path, flags).map_err(sql_err)?;
    conn.busy_timeout(SQLITE_BUSY_TIMEOUT).map_err(sql_err)?;
    conn.pragma_update(None, "query_only", "ON")
        .map_err(sql_err)?;

    read_kaccounts_from_conn(&conn)
}

#[derive(Debug)]
struct RawKAccount {
    id: i64,
    name: String,
    provider: String,
    global_settings: BTreeMap<String, String>,
    enabled_services: HashSet<String>,
    disabled_services: HashSet<String>,
}

fn read_kaccounts_from_conn(conn: &Connection) -> Result<Vec<KdeAccountRecord>> {
    let tables = list_tables(conn)?;
    if !tables.contains("accounts") {
        return Ok(Vec::new());
    }

    let services_by_id = if tables.contains("services") {
        load_services(conn)?
    } else {
        HashMap::new()
    };

    let enabled_pairs = if tables.contains("enabled") {
        load_enabled_pairs(conn)?
    } else {
        HashSet::new()
    };

    let raw_accounts = load_enabled_accounts(conn)?;
    let mut records = Vec::new();
    for mut raw in raw_accounts {
        if tables.contains("settings") {
            load_account_settings(conn, &mut raw, &services_by_id)?;
        }
        for &(acct_id, svc_id) in &enabled_pairs {
            if acct_id == raw.id
                && let Some(svc_name) = services_by_id.get(&svc_id)
            {
                raw.enabled_services.insert(svc_name.to_ascii_lowercase());
            }
        }
        if let Some(rec) = build_kaccount_record(&raw) {
            records.push(rec);
        }
    }
    records.sort_by(|a, b| a.summary.id.cmp(&b.summary.id));
    Ok(records)
}

fn list_tables(conn: &Connection) -> Result<HashSet<String>> {
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .map_err(sql_err)?;
    let rows = stmt
        .query_map([], |row| Ok(row.get::<_, String>(0)?.to_ascii_lowercase()))
        .map_err(sql_err)?;
    rows.collect::<std::result::Result<HashSet<_>, _>>()
        .map_err(sql_err)
}

fn load_services(conn: &Connection) -> Result<HashMap<i64, String>> {
    let mut stmt = conn
        .prepare("SELECT id, name FROM Services")
        .map_err(sql_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(sql_err)?;
    rows.collect::<std::result::Result<HashMap<_, _>, _>>()
        .map_err(sql_err)
}

fn load_enabled_pairs(conn: &Connection) -> Result<HashSet<(i64, i64)>> {
    let mut stmt = conn
        .prepare("SELECT account, service FROM Enabled")
        .map_err(sql_err)?;
    let rows = stmt
        .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))
        .map_err(sql_err)?;
    rows.collect::<std::result::Result<HashSet<_>, _>>()
        .map_err(sql_err)
}

fn load_enabled_accounts(conn: &Connection) -> Result<Vec<RawKAccount>> {
    let id_col = detect_accounts_id_col(conn)?;
    let sql = format!(
        "SELECT {id_col}, COALESCE(name, ''), COALESCE(provider, '') \
         FROM Accounts WHERE COALESCE(enabled, 1) != 0 ORDER BY {id_col} ASC LIMIT ?"
    );
    let mut stmt = conn.prepare(&sql).map_err(sql_err)?;
    let limit_i64 = i64::try_from(MAX_KACCOUNTS).unwrap_or(128);
    let rows = stmt
        .query_map([limit_i64], |row| {
            Ok(RawKAccount {
                id: row.get(0)?,
                name: row.get(1)?,
                provider: row.get(2)?,
                global_settings: BTreeMap::new(),
                enabled_services: HashSet::new(),
                disabled_services: HashSet::new(),
            })
        })
        .map_err(sql_err)?;
    rows.collect::<std::result::Result<Vec<_>, _>>()
        .map_err(sql_err)
}

fn detect_accounts_id_col(conn: &Connection) -> Result<&'static str> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(Accounts)")
        .map_err(sql_err)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(sql_err)?;
    for row in rows {
        let col = row.map_err(sql_err)?;
        if col.eq_ignore_ascii_case("id") {
            return Ok("id");
        }
        if col.eq_ignore_ascii_case("account_id") {
            return Ok("account_id");
        }
    }
    Ok("id")
}

fn load_account_settings(
    conn: &Connection,
    raw: &mut RawKAccount,
    services_by_id: &HashMap<i64, String>,
) -> Result<()> {
    let mut stmt = conn
        .prepare(
            "SELECT COALESCE(service, 0), COALESCE(key, ''), COALESCE(CAST(value AS TEXT), '') \
             FROM Settings WHERE account = ? LIMIT ?",
        )
        .map_err(sql_err)?;
    let limit_i64 = i64::try_from(MAX_SETTINGS_PER_ACCOUNT).unwrap_or(256);
    let rows = stmt
        .query_map([raw.id, limit_i64], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .map_err(sql_err)?;

    for row in rows {
        let (svc_id, key, val) = row.map_err(sql_err)?;
        let key_trimmed = key.trim();
        if key_trimmed.is_empty() {
            continue;
        }
        if svc_id == 0 {
            raw.global_settings.insert(key_trimmed.to_string(), val);
        } else if key_trimmed.eq_ignore_ascii_case("enabled")
            && let Some(svc_name) = services_by_id.get(&svc_id)
        {
            match val.trim().to_ascii_lowercase().as_str() {
                "true" | "1" => {
                    raw.enabled_services.insert(svc_name.to_ascii_lowercase());
                }
                "false" | "0" => {
                    raw.disabled_services.insert(svc_name.to_ascii_lowercase());
                }
                _ => {}
            }
        } else if !raw.global_settings.contains_key(key_trimmed) {
            // Preserve non-conflicting service-scoped settings (e.g. `dav/storagePath`).
            raw.global_settings.insert(key_trimmed.to_string(), val);
        }
    }
    Ok(())
}

fn build_kaccount_record(raw: &RawKAccount) -> Option<KdeAccountRecord> {
    let provider = sanitize_single_line(&raw.provider, 64).to_ascii_lowercase();
    if provider.is_empty() {
        return None;
    }

    let id = format!("kaccounts_{}", raw.id);
    let email = setting(&raw.global_settings, &["email", "username"])
        .filter(|s| s.contains('@'))
        .or_else(|| {
            let trimmed = sanitize_single_line(&raw.name, 256);
            trimmed.contains('@').then_some(trimmed)
        });
    let username = setting(&raw.global_settings, &["username", "email"])
        .or_else(|| email.clone())
        .or_else(|| {
            let trimmed = sanitize_single_line(&raw.name, 256);
            (!trimmed.is_empty()).then_some(trimmed)
        });

    let cred_id = setting(&raw.global_settings, &["CredentialsId"])
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&id| id > 0);
    let default_method = if provider == "google" {
        "oauth2"
    } else {
        "password"
    };
    let auth_method = setting(&raw.global_settings, &["auth/method"])
        .unwrap_or_else(|| default_method.to_string());
    let default_mech = if auth_method.eq_ignore_ascii_case("oauth2") {
        "web_server"
    } else {
        "password"
    };
    let auth_mechanism = setting(&raw.global_settings, &["auth/mechanism"])
        .unwrap_or_else(|| default_mech.to_string());
    let signon_params = extract_signon_params(&raw.global_settings);
    let auth_source = cred_id.map_or(KdeAuthSource::KeyringOnly, |credentials_id| {
        KdeAuthSource::Signon(SignonSpec {
            credentials_id,
            method: auth_method.to_ascii_lowercase(),
            mechanism: auth_mechanism,
            oauth_params: signon_params,
        })
    });

    if provider == "google" {
        return build_google_kaccount(id, raw, email, username, auth_source);
    }
    build_generic_or_dav_kaccount(id, provider, raw, email, username, auth_source)
}

fn build_google_kaccount(
    id: String,
    raw: &RawKAccount,
    email: Option<String>,
    username: Option<String>,
    auth_source: KdeAuthSource,
) -> Option<KdeAccountRecord> {
    let email_addr = email.filter(|e| {
        !e.chars()
            .any(|c| matches!(c, '/' | '?' | '#' | '\\') || c.is_whitespace())
    })?;
    let mail_on = is_service_allowed(raw, &["google-imap", "google-mail", "imap"]);
    let cal_on = is_service_allowed(raw, &["google-calendar", "google-groupware", "caldav"]);
    let contacts_on = is_service_allowed(raw, &["google-contacts", "google-groupware", "carddav"]);
    let tasks_on = is_service_allowed(
        raw,
        &["google-tasks", "google-groupware", "google-calendar"],
    );

    let caldav_url = cal_on
        .then(|| format!("https://apidata.googleusercontent.com/caldav/v2/{email_addr}/events"))
        .and_then(|u| validate_dav_base_url(&u).ok());
    let carddav_url = contacts_on
        .then(|| {
            format!("https://www.googleapis.com/carddav/v1/principals/{email_addr}/lists/default/")
        })
        .and_then(|u| validate_dav_base_url(&u).ok());

    let cal_enabled = caldav_url.is_some();
    let contacts_enabled = carddav_url.is_some();
    let display_label = format!("Google ({email_addr}) [KAccounts]");
    Some(KdeAccountRecord {
        summary: AccountSummary {
            id,
            name: sanitize_single_line(&display_label, 256),
            provider: "google".to_string(),
            email: Some(email_addr),
            source: AccountSource::KdeKAccounts,
            attention_needed: false,
            capabilities: AccountCapabilities {
                mail: mail_on,
                calendar: cal_enabled,
                contacts: contacts_enabled,
                tasks: tasks_on,
            },
        },
        auth_source,
        imap_host: mail_on.then(|| "imap.gmail.com".to_string()),
        imap_port: 993,
        imap_use_tls: true,
        imap_username: username.clone(),
        smtp: mail_on.then(|| KdeSmtpConfig {
            host: "smtp.gmail.com".to_string(),
            port: 465,
            use_implicit_tls: true,
            username: username.clone(),
        }),
        caldav_url,
        carddav_url,
        dav_username: username,
        google_tasks_enabled: tasks_on,
    })
}

fn build_generic_or_dav_kaccount(
    id: String,
    provider: String,
    raw: &RawKAccount,
    email: Option<String>,
    username: Option<String>,
    auth_source: KdeAuthSource,
) -> Option<KdeAccountRecord> {
    let imap_raw = setting(&raw.global_settings, &["imap/host", "imap_host"]);
    let (imap_host, imap_port) = match imap_raw {
        Some(ref host) => split_host_port(host, 993),
        None => (None, 993),
    };

    let (caldav_url, carddav_url) = resolve_kaccount_dav_urls(&raw.global_settings, &provider);
    if imap_host.is_none() && caldav_url.is_none() && carddav_url.is_none() {
        return None;
    }

    let cal_on = caldav_url.is_some()
        && is_service_allowed(
            raw,
            &["nextcloud-dav", "owncloud-dav", "dav-calendar", "caldav"],
        );
    let contacts_on = carddav_url.is_some()
        && is_service_allowed(
            raw,
            &["nextcloud-dav", "owncloud-dav", "dav-contacts", "carddav"],
        );
    let caldav_url = cal_on.then_some(caldav_url).flatten();
    let carddav_url = contacts_on.then_some(carddav_url).flatten();

    let raw_label = sanitize_single_line(&raw.name, 256);
    let name = if raw_label.is_empty() {
        format!("{provider} [KAccounts]")
    } else {
        format!("{raw_label} [KAccounts]")
    };

    Some(KdeAccountRecord {
        summary: AccountSummary {
            id,
            name: sanitize_single_line(&name, 256),
            provider,
            email,
            source: AccountSource::KdeKAccounts,
            attention_needed: false,
            capabilities: AccountCapabilities {
                mail: imap_host.is_some(),
                calendar: caldav_url.is_some(),
                contacts: carddav_url.is_some(),
                tasks: caldav_url.is_some(),
            },
        },
        auth_source,
        imap_host,
        imap_port,
        imap_use_tls: imap_port != 143,
        imap_username: username.clone(),
        smtp: None,
        caldav_url,
        carddav_url,
        dav_username: username,
        google_tasks_enabled: false,
    })
}

fn resolve_kaccount_dav_urls(
    settings: &BTreeMap<String, String>,
    provider: &str,
) -> (Option<String>, Option<String>) {
    let explicit_cal = setting(settings, &["caldav_url", "dav/calendarUrl"])
        .and_then(|u| validate_dav_base_url(&u).ok());
    let explicit_card = setting(settings, &["carddav_url", "dav/contactsUrl"])
        .and_then(|u| validate_dav_base_url(&u).ok());
    if explicit_cal.is_some() || explicit_card.is_some() {
        return (explicit_cal, explicit_card);
    }

    let Some(host_or_url) = setting(settings, &["dav/host", "server"]) else {
        return (None, None);
    };
    let base_origin = if host_or_url.starts_with("https://") || host_or_url.starts_with("http://") {
        host_or_url
    } else {
        format!("https://{host_or_url}")
    };
    let dav_path = setting(settings, &["dav/storagePath", "dav/path"]).unwrap_or_else(|| {
        if matches!(provider, "nextcloud" | "owncloud") {
            "/remote.php/dav/".to_string()
        } else {
            "/".to_string()
        }
    });
    let joined = format!(
        "{}/{}",
        base_origin.trim_end_matches('/'),
        dav_path.trim_start_matches('/')
    );
    let valid = validate_dav_base_url(&joined).ok();
    (valid.clone(), valid)
}

fn is_service_allowed(raw: &RawKAccount, names: &[&str]) -> bool {
    let matches = |set: &HashSet<String>| set.iter().any(|s| names.contains(&s.as_str()));
    !matches(&raw.disabled_services)
        && (raw.enabled_services.is_empty() || matches(&raw.enabled_services))
}

fn extract_signon_params(settings: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in settings {
        if let Some(param) = k
            .strip_prefix("auth/oauth2/web_server/")
            .or_else(|| k.strip_prefix("auth/oauth2/user_agent/"))
            && !v.trim().is_empty()
            && !param.eq_ignore_ascii_case("ClientSecret")
        {
            out.insert(param.to_string(), v.trim().to_string());
        }
    }
    out
}

fn setting(settings: &BTreeMap<String, String>, keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Some(val) = settings.get(key) {
            let clean = sanitize_single_line(val, 512);
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

#[allow(clippy::needless_pass_by_value)]
fn sql_err(err: rusqlite::Error) -> FolioError {
    FolioError::Backend(format!("KAccounts SQLite query failed: {err}"))
}
