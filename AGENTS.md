# AGENTS.md — folio-mcp

Guidance for AI agents and contributors working in this repository.

## Project Overview

**folio-mcp** is a pure-Rust, token-blind, read-only-by-default MCP server for system Mail, Calendar, Contacts, and Tasks. It combines OS-native account discovery (starting with GNOME Online Accounts over D-Bus on Linux, with clean traits ready for macOS EventKit/Contacts and Windows adapters) and standard open protocols (IMAP, CalDAV, CardDAV, OS keyring).

## Engineering Invariants

1. **Token-blind & read-only by default:**
   - Never print, log, serialize, or return OAuth access tokens, refresh tokens, or passwords in MCP tool outputs, stdout, or tracing logs. Always wrap credentials in `SecretString` with redacted `Debug`.
   - Never mutate remote mail/calendar/contact state in default mode. IMAP connections MUST open mailboxes using `EXAMINE` (read-only), never `SELECT` + flag mutations or `EXPUNGE`.
   - Keep `stdout` strictly reserved for MCP JSON-RPC 2.0 frames; all diagnostic logging MUST go to `stderr`.
2. **Strict Rust build hygiene:**
   - Rust Edition 2024, `unsafe_code = "forbid"`.
   - Enforce `clippy::all`, `clippy::pedantic`, and `clippy::cognitive_complexity` (`-D warnings`, with thresholds in `clippy.toml`).
   - Use typed `thiserror` errors (`FolioError`) in library code and `anyhow` only in `main.rs`. Avoid `unwrap()` / `expect()` in production paths.
   - Keep every source file under 500 lines (`./scripts/check-file-sizes.sh`) by decomposing cleanly by responsibility.
3. **Pure Rust, zero OpenSSL, zero Node:**
   - Use `rustls` + `webpki-roots` for all TLS (IMAP and HTTPS/WebDAV).
   - Use `zbus` (pure Rust D-Bus) on Linux so no C `libgoa` / `glib` build deps are required.
4. **Deterministic, flake-free tests:**
   - Test parsers (`mime`, `ics`, `vcard`, `webdav`), sanitization, config parsing, and MCP JSON-RPC framing offline with unit tests and local `wiremock` servers—never rely on live network calls or live user accounts in `cargo test`.
5. **Keep docs in sync:**
   - Update `CHANGELOG.md` under `## [Unreleased]` for notable changes and keep `ROADMAP.md` strictly forward-looking.

## Verification Commands

Run before committing or pushing any change:

```bash
./scripts/check-file-sizes.sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
