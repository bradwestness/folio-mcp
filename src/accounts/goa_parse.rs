//! Pure parsing helpers for GNOME Online Accounts D-Bus object properties.

use std::collections::HashMap;

use zbus::OwnedVariant;

use crate::accounts::goa::{GoaAccountRecord, GoaAuthKind, GoaSmtpConfig};
use crate::model::{AccountCapabilities, AccountSource, AccountSummary};

const ACCOUNT_IFACE: &str = "org.gnome.OnlineAccounts.Account";
const MAIL_IFACE: &str = "org.gnome.OnlineAccounts.Mail";
const CALENDAR_IFACE: &str = "org.gnome.OnlineAccounts.Calendar";
const CONTACTS_IFACE: &str = "org.gnome.OnlineAccounts.Contacts";
const OAUTH2_IFACE: &str = "org.gnome.OnlineAccounts.OAuth2Based";
const PASSWORD_IFACE: &str = "org.gnome.OnlineAccounts.PasswordBased";

pub(crate) fn dav_username(account: &GoaAccountRecord) -> String {
    if account.auth_kind == GoaAuthKind::Password
        && let Some(identity) = account.identity.as_deref().filter(|s| !s.is_empty())
    {
        return identity.to_string();
    }
    account
        .summary
        .email
        .clone()
        .or_else(|| account.imap_username.clone())
        .unwrap_or_default()
}

pub(crate) fn parse_goa_object(
    object_path: &str,
    interfaces: &HashMap<String, HashMap<String, OwnedVariant>>,
) -> Option<GoaAccountRecord> {
    let account_props = interfaces.get(ACCOUNT_IFACE)?;
    let id = prop_str(account_props, "Id")?;
    let provider_type = prop_str(account_props, "ProviderType").unwrap_or_else(|| "unknown".into());
    let provider_name =
        prop_str(account_props, "ProviderName").unwrap_or_else(|| provider_type.clone());
    let identity = prop_str(account_props, "Identity").filter(|s| !s.is_empty());
    let presentation = prop_str(account_props, "PresentationIdentity").filter(|s| !s.is_empty());
    let attention_needed = prop_bool(account_props, "AttentionNeeded").unwrap_or(false);
    let mail_disabled = prop_bool(account_props, "MailDisabled").unwrap_or(true);
    let cal_disabled = prop_bool(account_props, "CalendarDisabled").unwrap_or(true);
    let contacts_disabled = prop_bool(account_props, "ContactsDisabled").unwrap_or(true);
    let todo_disabled = prop_bool(account_props, "TodoDisabled").unwrap_or(true);

    let mail_props = interfaces.get(MAIL_IFACE);
    let (imap_host, imap_port, imap_use_tls, imap_username, mail_email) =
        parse_mail_props(mail_props, mail_disabled);
    let smtp = parse_smtp_props(mail_props, mail_disabled);

    let caldav_url = if cal_disabled {
        None
    } else {
        interfaces
            .get(CALENDAR_IFACE)
            .and_then(|p| prop_str(p, "Uri"))
            .filter(|u| !u.is_empty())
    };
    let carddav_url = if contacts_disabled {
        None
    } else {
        interfaces
            .get(CONTACTS_IFACE)
            .and_then(|p| prop_str(p, "Uri"))
            .filter(|u| !u.is_empty())
    };

    let auth_kind = if interfaces.contains_key(OAUTH2_IFACE) {
        GoaAuthKind::OAuth2
    } else if interfaces.contains_key(PASSWORD_IFACE) {
        GoaAuthKind::Password
    } else {
        GoaAuthKind::None
    };
    let google_tasks_enabled = provider_type.eq_ignore_ascii_case("google")
        && !todo_disabled
        && auth_kind == GoaAuthKind::OAuth2;

    let email = mail_email.or(presentation);
    let name = match &email {
        Some(addr) => format!("{provider_name} ({addr})"),
        None => provider_name,
    };

    let capabilities = AccountCapabilities {
        mail: imap_host.is_some(),
        calendar: caldav_url.is_some(),
        contacts: carddav_url.is_some(),
        tasks: google_tasks_enabled || caldav_url.is_some(),
    };

    Some(GoaAccountRecord {
        summary: AccountSummary {
            id,
            name,
            provider: provider_type,
            email,
            source: AccountSource::GnomeOnlineAccounts,
            attention_needed,
            capabilities,
        },
        object_path: object_path.to_string(),
        auth_kind,
        identity,
        imap_host,
        imap_port,
        imap_use_tls,
        imap_username,
        smtp,
        caldav_url,
        carddav_url,
        calendar_disabled: cal_disabled,
        contacts_disabled,
        google_tasks_enabled,
    })
}

fn parse_mail_props(
    mail_props: Option<&HashMap<String, OwnedVariant>>,
    mail_disabled: bool,
) -> (Option<String>, u16, bool, Option<String>, Option<String>) {
    let Some(props) = mail_props else {
        return (None, 993, true, None, None);
    };
    let email = prop_str(props, "EmailAddress").filter(|s| !s.is_empty());
    let supported = prop_bool(props, "ImapSupported").unwrap_or(false);
    if mail_disabled || !supported {
        return (None, 993, true, None, email);
    }
    let raw_host = prop_str(props, "ImapHost").filter(|s| !s.is_empty());
    let use_ssl = prop_bool(props, "ImapUseSsl").unwrap_or(true);
    let username = prop_str(props, "ImapUserName").filter(|s| !s.is_empty());
    let (host, port) = match raw_host {
        Some(h) => split_host_port(&h, if use_ssl { 993 } else { 143 }),
        None => (None, 993),
    };
    (host, port, use_ssl, username, email)
}

fn parse_smtp_props(
    mail_props: Option<&HashMap<String, OwnedVariant>>,
    mail_disabled: bool,
) -> Option<GoaSmtpConfig> {
    let props = mail_props?;
    let supported = prop_bool(props, "SmtpSupported").unwrap_or(false);
    if mail_disabled || !supported {
        return None;
    }
    let raw_host = prop_str(props, "SmtpHost").filter(|s| !s.is_empty())?;
    let use_ssl = prop_bool(props, "SmtpUseSsl").unwrap_or(true);
    let default_port = if use_ssl { 465 } else { 587 };
    let (host, port) = split_host_port(&raw_host, default_port);
    let host = host?;
    let username = prop_str(props, "SmtpUserName").filter(|s| !s.is_empty());
    Some(GoaSmtpConfig {
        host,
        port,
        use_implicit_tls: port == 465 || (use_ssl && port != 587),
        username,
    })
}

/// Splits an optional `host:port` string while preserving bare hostnames and IPv6 literals.
#[must_use]
pub fn split_host_port(raw: &str, default_port: u16) -> (Option<String>, u16) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, default_port);
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (Some(h.to_string()), port);
    }
    (Some(trimmed.to_string()), default_port)
}

fn prop_str(props: &HashMap<String, OwnedVariant>, key: &str) -> Option<String> {
    let val = props.get(key)?;
    <&str>::try_from(val).ok().map(ToString::to_string)
}

fn prop_bool(props: &HashMap<String, OwnedVariant>, key: &str) -> Option<bool> {
    let val = props.get(key)?;
    bool::try_from(val).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_host_and_optional_port() {
        assert_eq!(
            split_host_port("imap.gmail.com", 993),
            (Some("imap.gmail.com".to_string()), 993)
        );
        assert_eq!(
            split_host_port("mail.example.com:1993", 993),
            (Some("mail.example.com".to_string()), 1993)
        );
        assert_eq!(split_host_port("   ", 993), (None, 993));
    }

    fn str_val(s: &str) -> OwnedVariant {
        OwnedVariant::try_from(zbus::Variant::from(s)).expect("owned str")
    }

    #[test]
    fn password_dav_uses_account_identity_while_oauth_keeps_email() {
        let mut acct = HashMap::new();
        acct.insert("Id".into(), str_val("account_nc"));
        acct.insert("ProviderType".into(), str_val("owncloud"));
        acct.insert("Identity".into(), str_val("alice"));
        acct.insert(
            "PresentationIdentity".into(),
            str_val("alice@cloud.example.com"),
        );
        acct.insert("CalendarDisabled".into(), OwnedVariant::from(false));
        acct.insert("ContactsDisabled".into(), OwnedVariant::from(false));
        let dav = HashMap::from([(
            "Uri".into(),
            str_val("https://cloud.example.com/remote.php/dav/"),
        )]);
        let mut ifaces = HashMap::from([
            (ACCOUNT_IFACE.into(), acct),
            (CALENDAR_IFACE.into(), dav.clone()),
            (CONTACTS_IFACE.into(), dav),
            (PASSWORD_IFACE.into(), HashMap::new()),
        ]);

        let nc = parse_goa_object("/org/gnome/OnlineAccounts/Accounts/nc", &ifaces).expect("nc");
        assert_eq!(nc.identity.as_deref(), Some("alice"));
        assert_eq!(nc.summary.email.as_deref(), Some("alice@cloud.example.com"));
        assert_eq!(dav_username(&nc), "alice");

        // When Identity is absent on a PasswordBased account, fall back to summary.email.
        ifaces
            .get_mut(ACCOUNT_IFACE)
            .expect("acct")
            .remove("Identity");
        let fallback =
            parse_goa_object("/org/gnome/OnlineAccounts/Accounts/fb", &ifaces).expect("fb");
        assert_eq!(fallback.identity, None);
        assert_eq!(dav_username(&fallback), "alice@cloud.example.com");

        // OAuth2 accounts keep email (never numeric subject Identity).
        ifaces.remove(PASSWORD_IFACE);
        ifaces.insert(OAUTH2_IFACE.into(), HashMap::new());
        ifaces
            .get_mut(ACCOUNT_IFACE)
            .expect("acct")
            .insert("Identity".into(), str_val("112233445566778899"));
        let oauth =
            parse_goa_object("/org/gnome/OnlineAccounts/Accounts/g", &ifaces).expect("oauth");
        assert_eq!(dav_username(&oauth), "alice@cloud.example.com");
    }
}
