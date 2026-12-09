//! Account selection (exact ID precedence, ambiguity detection) and DAV base URL validation.

use url::{Host, Url};

use crate::accounts::DiscoveredAccount;
use crate::error::{FolioError, Result};

/// Validates a CalDAV/CardDAV base URL before fetching credentials.
///
/// Rejects embedded credentials (`user:pass@host`) and requires `https://` for all remote hosts,
/// permitting plaintext `http://` only for loopback hosts (`localhost`, `127.0.0.0/8`, `::1`).
pub(crate) fn validate_dav_base_url(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw.trim())
        .map_err(|err| FolioError::Config(format!("invalid DAV base URL: {err}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(FolioError::Config(
            "DAV base URL must not contain embedded credentials (store secrets in the OS keyring or GOA)"
                .into(),
        ));
    }
    let Some(host) = parsed.host() else {
        return Err(FolioError::Config(
            "DAV base URL must include a host".into(),
        ));
    };
    match parsed.scheme() {
        "https" => Ok(parsed.into()),
        "http" if is_loopback_host(&host) => Ok(parsed.into()),
        "http" => Err(FolioError::Config(
            "refusing to send DAV credentials over plaintext http:// to a non-loopback host (use https://)"
                .into(),
        )),
        _ => Err(FolioError::Config(
            "DAV base URL must use https:// (or http:// for loopback only)".into(),
        )),
    }
}

fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    }
}

pub(crate) fn select_account(
    all: Vec<DiscoveredAccount>,
    account_id: &str,
) -> Result<DiscoveredAccount> {
    let query = account_id.trim();
    if query.is_empty() {
        return Err(FolioError::AccountNotFound(account_id.to_string()));
    }

    let (mut id_matches, rest): (Vec<_>, Vec<_>) = all.into_iter().partition(|entry| {
        let s = entry.summary();
        let id = s.id.trim();
        !id.is_empty() && id.eq_ignore_ascii_case(query)
    });

    if id_matches.len() == 1 {
        return Ok(id_matches.swap_remove(0));
    }
    if id_matches.len() > 1 {
        let ids: Vec<String> = id_matches.iter().map(|e| e.summary().id).collect();
        return Err(FolioError::InvalidArgument(format!(
            "ambiguous account ID '{query}' matches multiple accounts ({}); ensure account IDs are unique",
            ids.join(", ")
        )));
    }

    let mut email_matches: Vec<_> = rest
        .into_iter()
        .filter(|entry| {
            entry
                .summary()
                .email
                .as_deref()
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .is_some_and(|e| e.eq_ignore_ascii_case(query))
        })
        .collect();

    if email_matches.len() == 1 {
        return Ok(email_matches.swap_remove(0));
    }
    if email_matches.len() > 1 {
        let ids: Vec<String> = email_matches.iter().map(|e| e.summary().id).collect();
        return Err(FolioError::InvalidArgument(format!(
            "ambiguous account email '{query}' matches multiple accounts ({}); specify the exact account ID instead",
            ids.join(", ")
        )));
    }

    Err(FolioError::AccountNotFound(account_id.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::AccountManager;
    use crate::config::{AppConfig, DiscoveryConfig, ManualAccountConfig};

    fn sample_manual(id: &str, email: Option<&str>) -> ManualAccountConfig {
        ManualAccountConfig {
            id: id.to_string(),
            name: id.to_string(),
            email: email.map(ToString::to_string),
            imap_host: None,
            imap_port: 993,
            imap_username: None,
            smtp_host: None,
            smtp_port: 465,
            smtp_username: None,
            caldav_url: None,
            caldav_username: None,
            carddav_url: None,
            carddav_username: None,
        }
    }

    #[test]
    fn validate_dav_base_url_enforces_tls_and_forbids_userinfo() {
        assert!(validate_dav_base_url("https://caldav.fastmail.com/dav/").is_ok());
        assert!(validate_dav_base_url("http://localhost:8080/dav/").is_ok());
        assert!(validate_dav_base_url("http://127.0.0.1:8080/dav/").is_ok());
        assert!(validate_dav_base_url("http://[::1]:8080/dav/").is_ok());

        let http_err = validate_dav_base_url("http://dav.example.com/dav/")
            .expect_err("remote plaintext http must be rejected");
        assert!(matches!(http_err, FolioError::Config(_)));

        let userinfo_err =
            validate_dav_base_url("https://alice:top-secret-pw@dav.example.com/dav/")
                .expect_err("embedded userinfo must be rejected");
        assert!(matches!(userinfo_err, FolioError::Config(_)));
        assert!(!userinfo_err.to_string().contains("top-secret-pw"));

        let file_err = validate_dav_base_url("file:///etc/passwd")
            .expect_err("non-http scheme must be rejected");
        assert!(matches!(file_err, FolioError::Config(_)));
    }

    #[test]
    fn select_account_prefers_exact_id_and_rejects_empty_or_ambiguous_queries() {
        let entries = vec![
            DiscoveredAccount::Manual(sample_manual("account_1", Some("alice@example.com"))),
            DiscoveredAccount::Manual(sample_manual(
                "alice@example.com",
                Some("other@example.com"),
            )),
        ];
        let picked = select_account(entries, "alice@example.com").expect("exact id wins");
        assert_eq!(picked.summary().id, "alice@example.com");

        let shared_email = vec![
            DiscoveredAccount::Manual(sample_manual("nextcloud", Some("alice@example.com"))),
            DiscoveredAccount::Manual(sample_manual("fastmail", Some("alice@example.com"))),
        ];
        let err = select_account(shared_email, "alice@example.com")
            .expect_err("shared email must be rejected as ambiguous");
        assert!(matches!(err, FolioError::InvalidArgument(_)));
        assert!(err.to_string().contains("nextcloud"));
        assert!(err.to_string().contains("fastmail"));

        let dup_ids = vec![
            DiscoveredAccount::Manual(sample_manual("dup", Some("a@example.com"))),
            DiscoveredAccount::Manual(sample_manual("DUP", Some("b@example.com"))),
        ];
        assert!(matches!(
            select_account(dup_ids, "dup"),
            Err(FolioError::InvalidArgument(_))
        ));

        let empty_entries = vec![DiscoveredAccount::Manual(sample_manual("", Some("")))];
        assert!(matches!(
            select_account(empty_entries, "   "),
            Err(FolioError::AccountNotFound(_))
        ));
    }

    #[tokio::test]
    async fn manual_dav_rejects_insecure_url_before_keyring_lookup() {
        let mut cal_acc = sample_manual("cal", Some("user@example.com"));
        cal_acc.caldav_url = Some("http://dav.example.com/cal/".into());
        let mut card_acc = sample_manual("card", Some("user@example.com"));
        card_acc.carddav_url = Some("https://user:s3cr3t@dav.example.com/card/".into());

        let mgr = AccountManager::new(AppConfig {
            discovery: DiscoveryConfig {
                gnome_online_accounts: false,
                macos_native: false,
                ..DiscoveryConfig::default()
            },
            accounts: vec![cal_acc, card_acc],
            ..AppConfig::default()
        });

        let cal_err = mgr
            .resolve_caldav("cal")
            .await
            .expect_err("remote http caldav must fail");
        assert!(matches!(cal_err, FolioError::Config(_)));

        let card_err = mgr
            .resolve_carddav("card")
            .await
            .expect_err("embedded userinfo carddav must fail");
        assert!(matches!(card_err, FolioError::Config(_)));
        assert!(!card_err.to_string().contains("s3cr3t"));
    }
}
