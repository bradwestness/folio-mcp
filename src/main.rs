//! CLI entry point for `folio-mcp`.

#![cfg_attr(
    not(any(target_os = "macos", target_os = "windows")),
    forbid(unsafe_code)
)]

use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use folio_mcp::accounts::AccountManager;
use folio_mcp::config::{WritesConfig, load_config};
use folio_mcp::keyring_store;
use folio_mcp::mcp::http::{HTTP_TOKEN_ENV, HttpServerConfig, serve_http};
use folio_mcp::mcp::serve_stdio;
use folio_mcp::sanitize::SecretString;

#[derive(Debug, Parser)]
#[command(
    name = "folio-mcp",
    version,
    about = "Token-blind, read-only-by-default MCP server for system Mail, Calendar, Contacts, and Tasks"
)]
struct Cli {
    /// Optional path to a custom `config.toml` (defaults to `~/.config/folio-mcp/config.toml`).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Enable Linux Evolution Data Server (EDS) local cache adapter for offline Calendar & Contacts queries.
    #[arg(long, global = true)]
    eds: bool,

    /// Enable optional read-only macOS Mail.app (`Envelope Index` + `.emlx`) backend.
    #[arg(long, global = true)]
    macos_mail_app: bool,

    /// Enable optional read-only Windows Classic Outlook COM (`Outlook.Application`) backend.
    #[arg(long, global = true)]
    windows_outlook: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Default, Args)]
struct ServeWriteFlags {
    /// Enable saving email drafts via IMAP APPEND (`create_draft`).
    #[arg(long)]
    allow_drafts: bool,
    /// Enable reversible mail triage (`triage_message`: read/unread/star/archive/label).
    #[arg(long)]
    allow_triage: bool,
    /// Enable creating/deleting calendar events via CalDAV (`create_event`, `delete_event`).
    #[arg(long)]
    allow_calendar_writes: bool,
    /// Enable creating/completing tasks (`create_task`, `complete_task`).
    #[arg(long)]
    allow_task_writes: bool,
    /// Enable creating contacts via CardDAV (`create_contact`).
    #[arg(long)]
    allow_contact_writes: bool,
    /// Convenience flag enabling drafts, triage, calendar, task, and contact writes (keeps `send_email` OFF).
    #[arg(long)]
    allow_safe_writes: bool,
    /// Enable irreversible outbound email sending via TLS SMTP (`send_email`).
    #[arg(long)]
    allow_send: bool,
}

impl ServeWriteFlags {
    fn apply_to(&self, writes: &mut WritesConfig) {
        if self.allow_safe_writes {
            writes.enable_safe_writes();
        }
        writes.drafts |= self.allow_drafts;
        writes.triage |= self.allow_triage;
        writes.calendar |= self.allow_calendar_writes;
        writes.tasks |= self.allow_task_writes;
        writes.contacts |= self.allow_contact_writes;
        writes.send |= self.allow_send;
    }
}

#[derive(Debug, Default, Args)]
struct ServeArgs {
    #[command(flatten)]
    writes: ServeWriteFlags,
    /// Serve Streamable HTTP MCP on a loopback address instead of stdio (defaults to `[http].bind` or `127.0.0.1:8787`).
    #[arg(long, value_name = "ADDR", num_args = 0..=1, default_missing_value = "")]
    http: Option<String>,
    /// Streamable HTTP MCP endpoint path (defaults to `[http].path` or `/mcp`).
    #[arg(long, value_name = "PATH")]
    http_path: Option<String>,
    /// Optional path to a file containing a shared HTTP Bearer token (never pass secrets on the CLI).
    #[arg(long, value_name = "FILE")]
    http_token_file: Option<PathBuf>,
    /// Additional allowed HTTP `Host` header hostname (repeatable; loopback hosts are always allowed).
    #[arg(long = "http-allow-host", value_name = "HOST")]
    http_allow_hosts: Vec<String>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the MCP server over stdio (default) or localhost Streamable HTTP (`--http`).
    Serve(ServeArgs),
    /// Print discovered accounts and enabled capabilities as JSON (never prints secrets).
    Accounts,
    /// Check OS account broker readiness and print a diagnostic summary.
    Doctor,
    /// Manage OS keyring secrets for manually configured accounts.
    Secret {
        #[command(subcommand)]
        action: SecretAction,
    },
}

#[derive(Debug, Subcommand)]
enum SecretAction {
    /// Store a secret in the OS keyring by reading it from stdin (never pass secrets on the CLI).
    Set {
        /// Account ID matching `[[accounts]].id` in `config.toml`.
        account_id: String,
        /// Service scope (`imap`, `smtp`, `caldav`, or `carddav`).
        #[arg(long, default_value = "imap")]
        service: String,
    },
    /// Delete a stored secret from the OS keyring.
    Delete {
        /// Account ID matching `[[accounts]].id` in `config.toml`.
        account_id: String,
        /// Service scope (`imap`, `smtp`, `caldav`, or `carddav`).
        #[arg(long, default_value = "imap")]
        service: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    // Logging MUST go strictly to stderr so stdout stays 100% pure MCP JSON-RPC.
    // Defense-in-depth: silence `async_imap` targets so IMAP wire/auth commands can never leak.
    let mut env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    if let Ok(directive) = "async_imap=off".parse() {
        env_filter = env_filter.add_directive(directive);
    }
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(env_filter)
        .init();

    let cli = Cli::parse();
    let mut cfg = load_config(cli.config.as_deref()).context("failed to load folio-mcp config")?;
    if cli.eds {
        cfg.discovery.evolution_data_server = true;
    }
    if cli.macos_mail_app {
        cfg.discovery.macos_mail_app = true;
    }
    if cli.windows_outlook {
        cfg.discovery.windows_outlook = true;
    }

    match cli
        .command
        .unwrap_or_else(|| Command::Serve(ServeArgs::default()))
    {
        Command::Serve(args) => {
            args.writes.apply_to(&mut cfg.writes);
            if let Some(bind_arg) = args.http {
                let bind_override = (!bind_arg.trim().is_empty()).then_some(bind_arg.as_str());
                let env_token = match std::env::var(HTTP_TOKEN_ENV) {
                    Ok(val) => Some(val),
                    Err(std::env::VarError::NotPresent) => None,
                    Err(std::env::VarError::NotUnicode(_)) => {
                        bail!("{HTTP_TOKEN_ENV} is set but contains non-UTF-8 bytes");
                    }
                };
                let http_cfg = HttpServerConfig::from_config(
                    &cfg.http,
                    bind_override,
                    args.http_path.as_deref(),
                    args.http_token_file.as_deref(),
                    env_token.as_deref(),
                    &args.http_allow_hosts,
                )
                .context("invalid Streamable HTTP MCP configuration")?;
                let manager = Arc::new(AccountManager::new(cfg));
                serve_http(manager, http_cfg)
                    .await
                    .context("MCP Streamable HTTP server error")?;
            } else {
                if args.http_path.is_some()
                    || args.http_token_file.is_some()
                    || !args.http_allow_hosts.is_empty()
                {
                    bail!("--http-path, --http-token-file, and --http-allow-host require --http");
                }
                let manager = AccountManager::new(cfg);
                serve_stdio(&manager)
                    .await
                    .context("MCP stdio server error")?;
            }
        }
        Command::Accounts => {
            let manager = AccountManager::new(cfg);
            let accounts = manager.list_accounts().await?;
            println!("{}", serde_json::to_string_pretty(&accounts)?);
        }
        Command::Doctor => run_doctor(cfg).await,
        Command::Secret { action } => handle_secret_action(action)?,
    }

    Ok(())
}

async fn run_doctor(cfg: folio_mcp::config::AppConfig) {
    let manager = AccountManager::new(cfg);
    let report = manager.doctor().await;
    println!("folio-mcp doctor (os: {})", report.os);
    for (name, status) in &report.checks {
        println!("  - {name}: {status}");
    }
    println!("\nDiscovered accounts ({}):", report.accounts.len());
    for acc in &report.accounts {
        let mut caps = Vec::new();
        if acc.capabilities.mail {
            caps.push("mail");
        }
        if acc.capabilities.calendar {
            caps.push("calendar");
        }
        if acc.capabilities.contacts {
            caps.push("contacts");
        }
        if acc.capabilities.tasks {
            caps.push("tasks");
        }
        let caps_str = if caps.is_empty() {
            "none".to_string()
        } else {
            caps.join(", ")
        };
        println!(
            "  * {} [{}] — {} (capabilities: {})",
            acc.id, acc.provider, acc.name, caps_str
        );
    }
}

/// Maximum accepted secret length read from stdin for `folio-mcp secret set`.
const MAX_SECRET_BYTES: usize = 4096;

fn handle_secret_action(action: SecretAction) -> Result<()> {
    match action {
        SecretAction::Set {
            account_id,
            service,
        } => {
            validate_account_id(&account_id)?;
            validate_service(&service)?;
            eprintln!("Enter secret for account '{account_id}' ({service}) via stdin, then EOF:");
            let secret = read_secret_from_reader(io::stdin())?;
            keyring_store::set_secret(&account_id, &service, &secret)?;
            eprintln!("Stored secret for '{account_id}' ({service}) in OS keyring.");
        }
        SecretAction::Delete {
            account_id,
            service,
        } => {
            validate_account_id(&account_id)?;
            validate_service(&service)?;
            keyring_store::delete_secret(&account_id, &service)?;
            eprintln!("Deleted secret for '{account_id}' ({service}) from OS keyring.");
        }
    }
    Ok(())
}

fn validate_account_id(account_id: &str) -> Result<()> {
    if account_id.is_empty()
        || account_id != account_id.trim()
        || account_id.len() > 256
        || account_id.chars().any(char::is_control)
    {
        bail!(
            "invalid account_id: must be non-empty, <= 256 bytes, and contain no leading/trailing whitespace or control characters"
        );
    }
    Ok(())
}

fn read_secret_from_reader<R: Read>(reader: R) -> Result<SecretString> {
    let mut buf = Vec::new();
    reader
        .take((MAX_SECRET_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .context("failed to read secret from stdin")?;
    if buf.len() > MAX_SECRET_BYTES {
        bail!("secret exceeds maximum allowed size of {MAX_SECRET_BYTES} bytes");
    }
    let raw = String::from_utf8(buf).context("secret must be valid UTF-8")?;
    let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.is_empty() {
        bail!("refusing to store empty secret");
    }
    if trimmed.chars().any(|c| matches!(c, '\0' | '\r' | '\n')) {
        bail!("refusing to store secret containing NUL or embedded newline characters");
    }
    Ok(SecretString::new(trimmed))
}

fn validate_service(service: &str) -> Result<()> {
    if matches!(service, "imap" | "smtp" | "caldav" | "carddav") {
        Ok(())
    } else {
        bail!("invalid --service '{service}' (expected one of: imap, smtp, caldav, carddav)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_account_id_rejects_empty_whitespace_and_control_chars() {
        assert!(validate_account_id("fastmail").is_ok());
        assert!(validate_account_id("work_2026").is_ok());
        assert!(validate_account_id("").is_err());
        assert!(validate_account_id("   ").is_err());
        assert!(validate_account_id(" fastmail").is_err());
        assert!(validate_account_id("fastmail ").is_err());
        assert!(validate_account_id("fast\nmail").is_err());
        assert!(validate_account_id("fast\0mail").is_err());
    }

    #[test]
    fn read_secret_enforces_size_cap_and_rejects_control_chars() {
        let ok = read_secret_from_reader(&b"my-app-password\r\n"[..]).expect("valid secret");
        assert_eq!(ok.expose(), "my-app-password");

        let exact = vec![b'a'; MAX_SECRET_BYTES];
        assert!(read_secret_from_reader(&exact[..]).is_ok());

        let too_large = vec![b'a'; MAX_SECRET_BYTES + 1];
        assert!(read_secret_from_reader(&too_large[..]).is_err());

        assert!(read_secret_from_reader(&b""[..]).is_err());
        assert!(read_secret_from_reader(&b"\r\n"[..]).is_err());
        assert!(read_secret_from_reader(&b"line1\nline2\n"[..]).is_err());
        assert!(read_secret_from_reader(&b"line1\rline2"[..]).is_err());
        assert!(read_secret_from_reader(&b"pass\0word"[..]).is_err());
        assert!(read_secret_from_reader(&[0xff, 0xfe][..]).is_err());
    }

    #[test]
    fn cli_parses_serve_http_flags() {
        let default_http = Cli::try_parse_from(["folio-mcp", "serve", "--http"]).expect("parse");
        match default_http.command {
            Some(Command::Serve(args)) => assert_eq!(args.http.as_deref(), Some("")),
            other => panic!("unexpected command: {other:?}"),
        }

        let custom_http = Cli::try_parse_from([
            "folio-mcp",
            "serve",
            "--http",
            "127.0.0.1:9191",
            "--http-path",
            "/folio",
            "--http-allow-host",
            "box.tailnet.ts.net",
        ])
        .expect("parse custom http");
        match custom_http.command {
            Some(Command::Serve(args)) => {
                assert_eq!(args.http.as_deref(), Some("127.0.0.1:9191"));
                assert_eq!(args.http_path.as_deref(), Some("/folio"));
                assert_eq!(args.http_allow_hosts, vec!["box.tailnet.ts.net"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
