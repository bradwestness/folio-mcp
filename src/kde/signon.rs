//! Pure-Rust `zbus` D-Bus client for Accounts-SSO `signond` (`com.google.code.AccountsSSO.SingleSignOn`).
//!
//! Fetches live OAuth2 access tokens or passwords for KDE `KAccounts` on demand with
//! `UiPolicy = 2` (`NoUserInteractionPolicy`) so `signond` never launches a blocking
//! `signon-ui` browser window inside a headless MCP server.

use std::collections::HashMap;
use std::time::Duration;

use zbus::{Connection, OwnedObjectPath, OwnedVariant, Variant};

use crate::error::{FolioError, Result};
use crate::kde::SignonSpec;
use crate::model::AuthMethod;
use crate::sanitize::SecretString;

/// D-Bus service name for Accounts-SSO `signond`.
pub const SIGNON_BUS: &str = "com.google.code.AccountsSSO.SingleSignOn";
/// Root object path for `signond` `AuthService`.
pub const SIGNON_PATH: &str = "/com/google/code/AccountsSSO/SingleSignOn";
/// D-Bus interface for creating authentication sessions.
pub const SIGNON_AUTH_SERVICE_IFACE: &str = "com.google.code.AccountsSSO.SingleSignOn.AuthService";
/// D-Bus interface for processing an active authentication session.
pub const SIGNON_AUTH_SESSION_IFACE: &str = "com.google.code.AccountsSSO.SingleSignOn.AuthSession";

/// `SignOn::NoUserInteractionPolicy` (`2`): fail cleanly instead of popping up a GUI login dialog.
pub const SIGNON_NO_UI_POLICY: u32 = 2;

const SIGNON_TIMEOUT: Duration = Duration::from_secs(15);

/// Fetches a fresh [`AuthMethod`] (OAuth2 access token or password) from `signond` over
/// the user's session D-Bus for `spec`.
pub async fn fetch_signon_auth(spec: &SignonSpec, username: &str) -> Result<AuthMethod> {
    let conn = connect_session().await?;
    fetch_signon_auth_with_connection(&conn, true, spec, username).await
}

/// Fetches a fresh [`AuthMethod`] from `signond` on an existing `zbus::Connection`
/// (directly testable over a private peer-to-peer D-Bus socket).
pub async fn fetch_signon_auth_with_connection(
    conn: &Connection,
    use_bus_name: bool,
    spec: &SignonSpec,
    username: &str,
) -> Result<AuthMethod> {
    let dest = use_bus_name.then_some(SIGNON_BUS);
    let session_path = open_auth_session(conn, dest, spec.credentials_id, &spec.method).await?;

    let mut session_data: HashMap<String, Variant<'_>> = HashMap::new();
    for (k, v) in &spec.oauth_params {
        if !k.eq_ignore_ascii_case("UiPolicy") {
            session_data.insert(k.clone(), Variant::from(v.as_str()));
        }
    }
    session_data.insert("UiPolicy".to_string(), Variant::U32(SIGNON_NO_UI_POLICY));

    let reply = tokio::time::timeout(
        SIGNON_TIMEOUT,
        conn.call_method(
            dest,
            session_path.as_str(),
            Some(SIGNON_AUTH_SESSION_IFACE),
            "process",
            &(session_data, spec.mechanism.as_str()),
        ),
    )
    .await
    .map_err(|_| {
        FolioError::Backend(format!(
            "KDE signond AuthSession.process timed out after {}s",
            SIGNON_TIMEOUT.as_secs()
        ))
    })?
    .map_err(|err| {
        FolioError::Backend(format!(
            "KDE signond authentication failed (re-authenticate in KDE Online Accounts if expired): {err}"
        ))
    })?;

    let out: HashMap<String, OwnedVariant> = reply.body().deserialize().map_err(|err| {
        FolioError::Parse(format!(
            "invalid KDE signond AuthSession.process reply: {err}"
        ))
    })?;

    if spec.method.eq_ignore_ascii_case("oauth2") {
        let token = extract_string(&out, "AccessToken").ok_or_else(|| {
            FolioError::Backend(
                "KDE signond OAuth2 session returned no AccessToken (re-authenticate in KDE Online Accounts)"
                    .into(),
            )
        })?;
        return Ok(AuthMethod::OAuth2Bearer {
            username: username.to_string(),
            access_token: SecretString::new(token),
        });
    }

    let secret = extract_string(&out, "Secret")
        .or_else(|| extract_string(&out, "AccessToken"))
        .ok_or_else(|| {
            FolioError::Backend("KDE signond password session returned no Secret".into())
        })?;
    let resolved_user = extract_string(&out, "UserName")
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| username.to_string());
    Ok(AuthMethod::Password {
        username: resolved_user,
        password: SecretString::new(secret),
    })
}

async fn open_auth_session(
    conn: &Connection,
    dest: Option<&str>,
    credentials_id: u32,
    method: &str,
) -> Result<String> {
    // Try standard 2-arg `getAuthSessionObjectPath(u, s)` first; fall back to 3-arg `(u, s, s)`
    // (`applicationContext`) used by newer Accounts-SSO `signond` builds.
    let first = tokio::time::timeout(
        SIGNON_TIMEOUT,
        conn.call_method(
            dest,
            SIGNON_PATH,
            Some(SIGNON_AUTH_SERVICE_IFACE),
            "getAuthSessionObjectPath",
            &(credentials_id, method),
        ),
    )
    .await
    .map_err(|_| {
        FolioError::Backend(format!(
            "KDE signond getAuthSessionObjectPath timed out after {}s",
            SIGNON_TIMEOUT.as_secs()
        ))
    })?;

    let reply = match first {
        Ok(msg) => msg,
        Err(first_err) => tokio::time::timeout(
            SIGNON_TIMEOUT,
            conn.call_method(
                dest,
                SIGNON_PATH,
                Some(SIGNON_AUTH_SERVICE_IFACE),
                "getAuthSessionObjectPath",
                &(credentials_id, method, ""),
            ),
        )
        .await
        .map_err(|_| {
            FolioError::Backend(format!(
                "KDE signond getAuthSessionObjectPath timed out after {}s",
                SIGNON_TIMEOUT.as_secs()
            ))
        })?
        .map_err(|second_err| {
            FolioError::Backend(format!(
                "KDE signond getAuthSessionObjectPath failed (is signond running?): {first_err}; {second_err}"
            ))
        })?,
    };

    if let Ok(path) = reply.body().deserialize::<OwnedObjectPath>() {
        return Ok(path.to_string());
    }
    let path_str: String = reply.body().deserialize().map_err(|err| {
        FolioError::Parse(format!(
            "invalid KDE signond session object path reply: {err}"
        ))
    })?;
    validate_session_object_path(&path_str)?;
    Ok(path_str)
}

fn validate_session_object_path(path: &str) -> Result<()> {
    if !path.starts_with('/') || path.len() > 256 || path.chars().any(char::is_control) {
        return Err(FolioError::Parse(
            "KDE signond returned malformed D-Bus session object path".into(),
        ));
    }
    Ok(())
}

fn extract_string(map: &HashMap<String, OwnedVariant>, key: &str) -> Option<String> {
    let val = map.get(key)?;
    <&str>::try_from(val)
        .ok()
        .map(ToString::to_string)
        .filter(|s| !s.is_empty())
}

async fn connect_session() -> Result<Connection> {
    let builder = zbus::connection::Builder::session().method_timeout(SIGNON_TIMEOUT);
    tokio::time::timeout(SIGNON_TIMEOUT, builder.build())
        .await
        .map_err(|_| {
            FolioError::Backend(format!(
                "KDE signond D-Bus session connect timed out after {}s",
                SIGNON_TIMEOUT.as_secs()
            ))
        })?
        .map_err(|err| FolioError::Backend(format!("failed to connect to session D-Bus: {err}")))
}
