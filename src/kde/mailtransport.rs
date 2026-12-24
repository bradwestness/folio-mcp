//! Pure-Rust parser and safe SMTP matcher for KDE `~/.config/mailtransports`.

use std::collections::BTreeMap;
use std::path::Path;

use crate::kde::kconfig::KConfigFile;
use crate::sanitize::sanitize_single_line;

/// Common second-level labels under 2-letter ccTLDs where the registrable domain is 3 labels
/// (e.g. `alice.co.uk`, `corp.com.au`), preventing cross-tenant collisions on `co.uk`.
const TWO_LABEL_CCTLD_SLDS: &[&str] = &[
    "ac", "ad", "art", "asn", "asso", "biz", "co", "com", "ed", "edu", "firm", "geek", "gen", "go",
    "gob", "gov", "gr", "gv", "id", "in", "ind", "info", "int", "kiwi", "lg", "ltd", "me", "mil",
    "mod", "ne", "net", "nhs", "nic", "nom", "or", "org", "per", "plc", "police", "pp", "presse",
    "priv", "pro", "rec", "res", "sch", "school", "sld", "store", "tm", "web",
];

/// Generic mail-service host prefixes stripped when comparing tenant subdomains.
const MAIL_HOST_PREFIXES: &[&str] = &[
    "imap",
    "imap4",
    "imaps",
    "incoming",
    "mail",
    "mx",
    "outgoing",
    "pop",
    "pop3",
    "relay",
    "send",
    "smtp",
    "smtps",
    "submission",
];

#[derive(Debug, Clone)]
pub(crate) struct MailTransport {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) use_implicit_tls: bool,
    pub(crate) user: Option<String>,
    pub(crate) transport_id: String,
}

/// Loads SMTP transports from `$XDG_CONFIG_HOME/mailtransports`.
pub(crate) fn load_mail_transports(config_dir: &Path) -> Vec<MailTransport> {
    let path = config_dir.join("mailtransports");
    let Ok(kcfg) = KConfigFile::load_bounded(&path, config_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (section, values) in kcfg.sections() {
        let Some(transport_id) = section.strip_prefix("Transport ").map(str::trim) else {
            continue;
        };
        if transport_id.is_empty() {
            continue;
        }
        if let Some(t) = parse_transport_section(transport_id, values) {
            out.push(t);
        }
    }
    out
}

fn parse_transport_section(
    transport_id: &str,
    values: &BTreeMap<String, String>,
) -> Option<MailTransport> {
    // Only SMTP transports (`type` absent or `0` or `smtp`).
    if let Some(kind) = values.get("type") {
        let k = kind.trim().to_ascii_lowercase();
        if !k.is_empty() && k != "0" && k != "smtp" {
            return None;
        }
    }
    let host = values
        .get("host")
        .map(|s| sanitize_single_line(s, 256))
        .filter(|s| !s.is_empty())?;
    let encryption = values
        .get("encryption")
        .map_or_else(|| "SSL".to_string(), |s| s.trim().to_ascii_uppercase());
    if encryption == "NONE" && !is_loopback_host(&host) {
        return None;
    }
    let use_implicit_tls = encryption == "SSL";
    let default_port = if use_implicit_tls { 465 } else { 587 };
    let port = values
        .get("port")
        .and_then(|p| p.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(default_port);
    let user = values
        .get("user")
        .map(|s| sanitize_single_line(s, 256))
        .filter(|s| !s.is_empty());

    Some(MailTransport {
        host,
        port,
        use_implicit_tls,
        user,
        transport_id: transport_id.to_string(),
    })
}

/// Matches an Akonadi IMAP account to its corresponding SMTP transport without ever
/// cross-binding another user's credentials or colliding on multi-label public suffixes.
pub(crate) fn match_mail_transport(
    transports: &[MailTransport],
    username: Option<&str>,
    imap_host: &str,
) -> Option<MailTransport> {
    if let Some(user) = username {
        if let Some(exact_same_domain) = transports.iter().find(|t| {
            t.user
                .as_deref()
                .is_some_and(|u| u.eq_ignore_ascii_case(user))
                && hosts_share_mail_domain(imap_host, &t.host)
        }) {
            return Some(exact_same_domain.clone());
        }
        if user.contains('@')
            && let Some(exact_email) = transports.iter().find(|t| {
                t.user
                    .as_deref()
                    .is_some_and(|u| u.eq_ignore_ascii_case(user))
            })
        {
            return Some(exact_email.clone());
        }
    }
    // Domain fallback is strictly limited to userless transports so one user's
    // SMTP credentials/KWallet key can never be cross-bound to another user's IMAP account.
    transports
        .iter()
        .find(|t| t.user.is_none() && hosts_share_mail_domain(imap_host, &t.host))
        .cloned()
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    let h = host.trim();
    h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1"
}

fn normalize_host(host: &str) -> Option<&str> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn is_ip_literal(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<std::net::IpAddr>().is_ok()
}

fn registrable_domain(host: &str) -> Option<&str> {
    if host.split('.').any(str::is_empty) {
        return None;
    }
    let mut parts = host.rsplit('.');
    let tld = parts.next()?;
    let sld = parts.next()?;
    let is_cctld_two_label = tld.len() == 2
        && tld.bytes().all(|b| b.is_ascii_alphabetic())
        && TWO_LABEL_CCTLD_SLDS
            .iter()
            .any(|s| s.eq_ignore_ascii_case(sld));
    if is_cctld_two_label {
        let third = parts.next()?;
        let suffix_len = third.len() + 1 + sld.len() + 1 + tld.len();
        host.get(host.len().checked_sub(suffix_len)?..)
    } else {
        let suffix_len = sld.len() + 1 + tld.len();
        host.get(host.len().checked_sub(suffix_len)?..)
    }
}

fn strip_mail_prefixes(mut host: &str) -> &str {
    while let Some((first, rest)) = host.split_once('.') {
        if rest.contains('.')
            && MAIL_HOST_PREFIXES
                .iter()
                .any(|p| p.eq_ignore_ascii_case(first))
        {
            host = rest;
        } else {
            break;
        }
    }
    host
}

fn hosts_share_mail_domain(imap_host: &str, smtp_host: &str) -> bool {
    let (Some(imap), Some(smtp)) = (normalize_host(imap_host), normalize_host(smtp_host)) else {
        return false;
    };
    if imap.eq_ignore_ascii_case(smtp) {
        return true;
    }
    if is_ip_literal(imap) || is_ip_literal(smtp) {
        return false;
    }
    let (Some(imap_domain), Some(smtp_domain)) =
        (registrable_domain(imap), registrable_domain(smtp))
    else {
        return false;
    };
    if !imap_domain.eq_ignore_ascii_case(smtp_domain) {
        return false;
    }
    let imap_stripped = strip_mail_prefixes(imap);
    let smtp_stripped = strip_mail_prefixes(smtp);
    if imap_stripped.len() > imap_domain.len() && smtp_stripped.len() > smtp_domain.len() {
        return imap_stripped.eq_ignore_ascii_case(smtp_stripped);
    }
    true
}
