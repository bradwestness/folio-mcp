# Architecture & Protocols

`folio-mcp` separates **OS account discovery** from **standard open-protocol clients** so the core server stays pure Rust, cross-platform, and testable without live cloud accounts.

## Module Overview

| Module | Responsibility |
| :--- | :--- |
| `src/accounts/mod.rs` | Unified `AccountManager` merging OS-native discovery and manual `config.toml` entries, applying allow/deny policy and resolving live credentials on demand. |
| `src/accounts/goa.rs` | Linux (`#[cfg(target_os = "linux")]`) pure-Rust `zbus` client talking to `org.gnome.OnlineAccounts` (`ObjectManager.GetManagedObjects`, `OAuth2Based.GetAccessToken`, `PasswordBased.GetPassword`). |
| `src/eds/` | Optional Linux Evolution Data Server (EDS) D-Bus local cache adapter for offline Calendar and Contacts queries. |
| `src/kde/` | Native Linux KDE Plasma `KAccounts` (read-only SQLite `accounts.db` + `signond` D-Bus) and Akonadi (`KConfig` + `mailtransports` + `KWallet 6/5` D-Bus) discovery and credential resolution. |
| `src/macos/` | Native macOS `EventKit` + `Contacts.framework` (`objc2`) and optional read-only Apple Mail.app (`Envelope Index` SQLite + `.emlx`) backends. |
| `src/windows/` | Optional read-only Windows Classic Outlook COM (`Outlook.Application` late-bound `IDispatch` on bounded STA worker threads) adapter + cross-platform normalizers. |
| `src/keyring_store.rs` | Thin cross-platform OS keyring wrapper (`keyring` crate with pure-Rust `async-secret-service` on Linux, `apple-native` Keychain on macOS, `windows-native` Credential Manager on Windows). |
| `src/mail/` | `async-imap` + `tokio-rustls` + `webpki-roots` read-only-by-default IMAP client (`XOAUTH2` + `LOGIN`), `mail-parser` RFC 5322/MIME extraction, and opt-in drafts, label-safe triage, and TLS SMTP send. |
| `src/caldav/` | CalDAV discovery (`PROPFIND`), `calendar-query` `REPORT`, pure-Rust RFC 5545 `VEVENT`/`VTODO` parser + recurrence expander (`RRULE`/`RDATE`/`EXDATE`/`RECURRENCE-ID`), and opt-in event writes. |
| `src/carddav/` | CardDAV addressbook discovery, `addressbook-query` with RFC 6352 `PROPFIND` + `addressbook-multiget` fallback, pure-Rust vCard 3.0/4.0 parser, and opt-in contact creation. |
| `src/tasks/` | Unified Tasks client routing Google GOA/KDE accounts to the Google Tasks REST API and other accounts to CalDAV `VTODO`, with opt-in task creation and completion. |
| `src/webdav/` | Shared `reqwest` (rustls) DAV transport, token-blind error redaction, and `quick-xml` `<multistatus>` parser. |
| `src/sanitize/` | `SecretString` redaction wrapper, HTML5-aware plain-text stripping, invisible-char removal, and bounded truncation. |
| `src/mcp/` | Stdio (`serve_io`) and localhost Streamable HTTP (`http.rs`, `http_config.rs`, `http_handler.rs`, `http_security.rs`) JSON-RPC 2.0 MCP transports plus the 11 read-only + 8 opt-in write tool schema/dispatch layer. |

## Why Pure-Rust Open Protocols?

1. **Zero C desktop library dependencies:** Using `zbus` on Linux avoids `libgoa` / `glib` C headers; using `rustls` + `webpki-roots` avoids OpenSSL across Linux, macOS, and Windows.
2. **Provider portability:** Because GNOME Online Accounts vends standard IMAP, CalDAV, and CardDAV endpoints alongside auto-refreshed tokens, the exact same protocol layer serves Google, Nextcloud, Fastmail, iCloud, Radicale, and self-hosted servers.
3. **Deterministic offline testing:** Every parser (`mime`, `ics`, `vcard`, `webdav`), the MCP stdio loop, `wiremock` DAV/Tasks tests, and a loopback `tokio-rustls` mock IMAP server run in `cargo test` on Linux, macOS, and Windows CI runners without network access.
