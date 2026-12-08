# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Initial `folio-mcp` Rust MCP stdio server with 11 read-only PIM tools across Mail, Calendar, Contacts, and Tasks.
- Linux GNOME Online Accounts (`org.gnome.OnlineAccounts`) auto-discovery and on-demand OAuth2/password credential resolution via pure-Rust `zbus`.
- Cross-platform manual account configuration (`~/.config/folio-mcp/config.toml`) backed by the native OS keyring (`keyring`).
- Pure-Rust IMAP (`async-imap` + `rustls` + `XOAUTH2` + Gmail `X-GM-RAW` / `X-GM-THRID`), CalDAV (`VEVENT`/`VTODO`), CardDAV (`VCARD`), and Google Tasks clients.
- CLI subcommands (`serve`, `accounts`, `doctor`, `secret set/delete`) and prompt-injection hygiene / token redaction.
