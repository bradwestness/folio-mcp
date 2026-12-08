# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.2.0] - 2026-12-08

### Added
- Granular opt-in write support across all four domains (strictly disabled by default; omitted from `tools/list` unless explicitly opted in via CLI flags or `[writes]` in `config.toml`):
  - **Mail drafts (`--allow-drafts`):** `create_draft` via IMAP `APPEND` (`\Draft \Seen`).
  - **Reversible mail triage (`--allow-triage`):** `triage_message` (`mark_read`, `mark_unread`, `star`, `unstar`, `archive`, `add_label`).
  - **Calendar writes (`--allow-calendar-writes`):** `create_event` and `delete_event` via CalDAV `PUT`/`DELETE`.
  - **Contact writes (`--allow-contact-writes`):** `create_contact` via CardDAV `PUT` (vCard 3.0).
  - **Task writes (`--allow-task-writes`):** `create_task` and `complete_task` via Google Tasks REST `POST`/`PATCH` and CalDAV `VTODO` `PUT`.
  - **Outbound email (`--allow-send`, kept separate from `--allow-safe-writes`):** `send_email` via pure-Rust TLS SMTP (`rustls`, implicit TLS 465 + `STARTTLS` 587, `AUTH XOAUTH2` + `AUTH PLAIN`).
- GNOME Online Accounts SMTP discovery (`SmtpSupported`, `SmtpHost`, `SmtpUseSsl`) and manual `smtp_host`/`smtp_port`/`--service smtp` keyring support.
- Offline loopback TLS IMAP/SMTP and `wiremock` DAV/Tasks write integration tests (`tests/write_ops.rs`).

## [0.1.0] - 2026-12-08

### Added
- Initial `folio-mcp` Rust MCP stdio server with 11 read-only PIM tools across Mail, Calendar, Contacts, and Tasks.
- Linux GNOME Online Accounts (`org.gnome.OnlineAccounts`) auto-discovery and on-demand OAuth2/password credential resolution via pure-Rust `zbus`.
- Cross-platform manual account configuration (`~/.config/folio-mcp/config.toml`) backed by the native OS keyring (`keyring`).
- Pure-Rust IMAP (`async-imap` + `rustls` + `XOAUTH2` + Gmail `X-GM-RAW` / `X-GM-LABELS`), CalDAV (`VEVENT`/`VTODO`), CardDAV (`VCARD` + RFC 6352 `PROPFIND`/`addressbook-multiget` fallback), and Google Tasks clients.
- CLI subcommands (`serve`, `accounts`, `doctor`, `secret set/delete`), prompt-injection hygiene, and `SecretString` redaction.
- Cross-platform GitHub Release workflow (Linux `x86_64`/`aarch64`, macOS `arm64`/`x86_64`, Windows `x86_64` + `SHA256SUMS.txt`) and SHA-256-verifying one-line installers (`scripts/install.sh` and `scripts/install.ps1`).
- Project site (`folio-mcp.westness.cc`), Rust API docs, and synced GitHub Wiki.
