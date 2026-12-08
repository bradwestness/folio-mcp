# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.0] - 2026-12-08

### Added
- Initial `folio-mcp` Rust MCP stdio server with 11 read-only PIM tools across Mail, Calendar, Contacts, and Tasks.
- Linux GNOME Online Accounts (`org.gnome.OnlineAccounts`) auto-discovery and on-demand OAuth2/password credential resolution via pure-Rust `zbus`.
- Cross-platform manual account configuration (`~/.config/folio-mcp/config.toml`) backed by the native OS keyring (`keyring`).
- Pure-Rust IMAP (`async-imap` + `rustls` + `XOAUTH2` + Gmail `X-GM-RAW` / `X-GM-LABELS`), CalDAV (`VEVENT`/`VTODO`), CardDAV (`VCARD` + RFC 6352 `PROPFIND`/`addressbook-multiget` fallback), and Google Tasks clients.
- CLI subcommands (`serve`, `accounts`, `doctor`, `secret set/delete`), prompt-injection hygiene, and `SecretString` redaction.
- Cross-platform GitHub Release workflow (Linux `x86_64`/`aarch64`, macOS `arm64`/`x86_64`, Windows `x86_64` + `SHA256SUMS.txt`) and SHA-256-verifying one-line installers (`scripts/install.sh` and `scripts/install.ps1`).
- Project site (`folio-mcp.westness.cc`), Rust API docs, and synced GitHub Wiki.
