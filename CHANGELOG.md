# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.7.0] - 2026-12-24

### Added
- **KDE Plasma Account Auto-Discovery (`KAccounts` + `Akonadi`, `[discovery] kde_accounts = true`):**
  - Native pure-Rust Linux KDE Plasma account auto-discovery (zero C `libaccounts-glib`/`libkwallet` dependencies, zero `unsafe`, enabled by default alongside GNOME Online Accounts and short-circuiting cleanly on non-KDE systems) (`src/kde/{mod,kconfig,kaccounts,akonadi,mailtransport,kwallet,signon}.rs`):
    - **KAccounts (`AccountSource::KdeKAccounts`):** Opens `$XDG_CONFIG_HOME/libaccounts-glib/accounts.db` strictly read-only (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`), maps Google (`imap.gmail.com`, `smtp.gmail.com`, CalDAV, CardDAV, Google Tasks), Nextcloud/ownCloud, and generic IMAP/DAV accounts, strips `ClientSecret`, and fetches live OAuth2 tokens or passwords on demand from `com.google.code.AccountsSSO.SingleSignOn` (`signond`) over `zbus` with `UiPolicy = 2` (`NoUserInteractionPolicy`, supporting both 2-arg and 3-arg `getAuthSessionObjectPath` variants).
    - **Akonadi (`AccountSource::KdeAkonadi`):** Scans bounded `$XDG_CONFIG_HOME/akonadi_imap_resource_*rc`, `akonadi_davgroupware_resource_*rc`, and `mailtransports` `KConfig` files with canonicalized symlink-escape protection, enforces TLS on remote IMAP/SMTP and HTTPS without userinfo on DAV URLs, prevents SMTP cross-binding across users and multi-label public suffixes, and reads credentials non-blockingly from `KWallet` (`org.kde.kwalletd6` with Plasma 5 `org.kde.kwalletd5` fallback, checking `isOpen` before `open` so locked wallets never trigger GUI unlock modals) with OS keyring fallback.
    - Reports KDE `KAccounts`/Akonadi count and non-blocking `KWallet` status in `folio-mcp doctor`, and ships cross-platform offline SQLite/`KConfig` fixtures plus live Linux wire-level peer-to-peer `zbus` D-Bus mock tests (`tests/kde.rs`).
- **Windows Classic Outlook COM Backend (`--windows-outlook` / `[discovery] windows_outlook = true`):**
  - Strictly opt-in, read-only, token-blind local Windows Classic Outlook COM (`Outlook.Application` late-bound `IDispatch`) adapter (`src/windows/{mod,dispatch,outlook,outlook_query,outlook_extract,normalize_mail,normalize_calendar,normalize_contacts_tasks}.rs`) supporting Mail (`list_mailboxes`, `search_messages`, `read_message`, `read_thread` via `ConversationID`), Calendar (`list_calendars`, `list_events` with `olk:` folder IDs and Outlook recurrence expansion), Contacts (`search_contacts`, `get_contact`), and Tasks (`list_task_lists`, `list_tasks`).
  - Runs all Win32 COM calls on bounded dedicated STA worker threads (15-second timeout, max 4 in-flight) with RAII `CoInitializeEx`/`CoUninitialize` and `EXCEPINFO` cleanup, non-destructive `CLSIDFromProgID` probing in `folio-mcp doctor`, bounded BFS folder discovery with `EntryID` cycle guards, deterministic non-zero `EntryID -> u32` UID mapping with bounded FIFO caching, OLE Automation `VT_DATE` conversion (filtering Outlook's `4501-01-01` sentinel), HTML prompt-injection stripping, and fail-closed rejection of read-only `olk:` IDs on write tools and non-Outlook accounts.
- **Cross-Platform macOS & Windows Integration Test Coverage:**
  - Live Windows COM `IDispatch` integration tests (`tests/windows.rs`, `#[cfg(target_os = "windows")]`) exercising `folio-mcp`'s real Win32 COM STA adapter end-to-end against an in-process `#[implement(IDispatch)]` mock Outlook object tree on `windows-latest` CI runners (verifying `VARIANT` BSTR/DATE/BOOL/I4/DISPATCH marshalling, `Sort` → `IncludeRecurrences` → `Restrict` ordering, `Count == i32::MAX` bounds, BFS cycle guards, and `doctor` diagnostics).
  - Live macOS native runtime tests (`tests/macos.rs`, `#[cfg(target_os = "macos")]`) verifying non-blocking `EventKit` / `Contacts.framework` TCC probes, `folio-mcp doctor` checks, argument validation, and fail-closed unauthorized handling on `macos-latest`.
  - Cross-platform compiled binary E2E suite (`tests/cross_platform_e2e.rs`) spawning the real `folio-mcp` executable across Linux, macOS, and Windows for `doctor`, `accounts`, `serve` stdio (including Windows `\r\n` framing), `serve --http` with `--http-token-file`, plus a real OS keyring (`secret set`/`delete`) + loopback CalDAV/CardDAV E2E test executed natively against macOS Keychain and Windows Credential Manager in CI.

## [0.6.0] - 2026-12-16

### Added
- **Localhost Streamable HTTP MCP Transport (`127.0.0.1`):**
  - Optional Streamable HTTP server mode (`folio-mcp serve --http [127.0.0.1:8787]`, `--http-path`, `--http-token-file`, `--http-allow-host`, and `[http]` section in `config.toml`) built directly on `hyper` HTTP/1.1 with zero new transitive crates (`src/mcp/{http,http_config,http_handler,http_security}.rs`).
  - Strictly enforces loopback-only binding (`127.0.0.1`, `::1`, or `localhost`; rejects `0.0.0.0` and non-loopback IPs) and serves `POST /mcp` (JSON-RPC 2.0 requests, bounded batches, `202 Accepted` for notifications, `405 Method Not Allowed` with `Allow: POST` for `GET`/`DELETE`) alongside a read-only `GET`/`HEAD /healthz` probe.
  - Hardened against browser CSRF, DNS rebinding, and resource exhaustion: rejects requests carrying an `Origin` header (`403`), enforces single loopback or explicitly allowlisted `Host` headers (`403`), verifies optional `Authorization: Bearer` tokens (`--http-token-file`, `FOLIO_MCP_HTTP_TOKEN`, or `[http].token_file` — never inline TOML or CLI argv) in constant time via SHA-256 + `subtle::ConstantTimeEq`, validates `Content-Type: application/json`, `Accept`, and `MCP-Protocol-Version`, caps concurrent connections (64), request/response frames (1 MiB), header/body/request durations, and idle keep-alive sockets, and shuts down gracefully on `Ctrl-C`/`SIGTERM`.
  - Offline integration & security test suite (`tests/http_mcp.rs`) covering MCP lifecycle, batches, keep-alive, bearer auth, DNS rebinding, chunked oversized bodies, and config validation.

### Changed
- **Project site (`site/`):** Redesigned `https://folio-mcp.westness.cc` with a top-down skeuomorphic writer's desk theme featuring an interactive oversized monthly desk calendar pad, stitched leather desk blotter, top-down books/coffee mug/pens/pencil, stationery-styled PIM tool cards (airmail envelope, spiral planner, Rolodex index card, yellow legal clipboard), open hardcover ledger with Stdio & Streamable HTTP config tabs, and sunlit-study / late-night desk-lamp theme toggle.

## [0.5.1] - 2026-12-09

### Changed
- **Label-safe Gmail archiving & mark-read default (`triage_message`):**
  - `MailTriageAction::Archive { mark_read }` and MCP `triage_message` (`action: "archive"`) now mark archived messages as read (`\Seen`) by default (`mark_read: true`; pass `mark_read: false` to preserve unread state), always setting `\Seen` after destination discovery and before `UID MOVE` so UIDs stay valid and `LIST` errors leave zero side effects.
  - Hardened Gmail archiving (`src/mail/write.rs`): resolves Gmail's All Mail folder via the RFC 6154 `\All` special-use attribute (supporting localized Gmail accounts and `[Google Mail]/All Mail`, skipping `\NoSelect` containers) when archiving from `INBOX`, and removes only `\Inbox` via `-X-GM-LABELS.SILENT (\Inbox)` when archiving from a non-`INBOX` mailbox (e.g. a custom label folder or All Mail) so custom labels are never stripped.
  - Hardened IMAP write protocol handling (`src/mail/write.rs`): negotiates `UTF8=ACCEPT` with Modified UTF-7 encoding/decoding fallback across `SELECT`/`APPEND`/`UID MOVE`/`UID COPY`/`X-GM-LABELS`, verifies tagged `Response::Done` status and unexpected EOF across all write/LIST commands, sanitizes discovered mailbox display names, avoids self-`UID MOVE` when already in the target Archive folder on non-Gmail IMAP, and extracts RFC 5322 composition into `src/mail/compose.rs`.

## [0.5.0] - 2026-12-08

### Added
- **macOS Native Backends (`EventKit` + `Contacts.framework` + Mail.app):**
  - Native zero-config Calendar, Reminders, and Contacts discovery on macOS (`macos_native`, `AccountSource::MacosNative`, enabled by default via `[discovery] macos_native = true`) powered by `objc2-event-kit` and `objc2-contacts` (`src/macos/{mod,eventkit,eventkit_extract,contacts,normalize,normalize_eventkit,normalize_contacts}.rs`):
    - **Calendar (`list_calendars`, `list_events`):** Discovers `EKEntityType::Event` calendars with `ek:<id>` scoping, chunks multi-year spans within Apple's 4-year `EventKit` predicate ceiling, maps recurring occurrences/attendees/status/all-day dates cleanly, and sanitizes all fields.
    - **Reminders (`list_task_lists`, `list_tasks`):** Discovers `EKEntityType::Reminder` lists, uses `predicateForIncompleteRemindersWithDueDateStarting:ending:calendars:` when `include_completed` is false, bridges completion blocks safely with `cancelFetchRequest` timeout cleanup, and formats `NSDateComponents` due dates.
    - **Contacts (`search_contacts`, `get_contact`):** Enumerates `CNContactStore` with bounded collection (`MAX_MACOS_CONTACTS = 2,000`) and automatic fallback when macOS 13+ denies `CNContactNoteKey` (`CNErrorCodeUnauthorized`), reusing the shared contact query/exact-match engine.
    - Non-blocking macOS TCC authorization checks in `folio-mcp doctor` and `list_accounts` (never triggering blocking GUI permission modals during diagnostics or discovery).
  - Optional read-only **Apple Mail.app** backend (`macos_mail_app`, `AccountSource::MacosMailApp`, strictly opt-in via `--macos-mail-app` or `[discovery] macos_mail_app = true`) (`src/macos/{emlx,mail_app,mail_app_sql}.rs`):
    - Discovers the newest `~/Library/Mail/V<N>/MailData/Envelope Index` and opens SQLite strictly read-only (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`) across modern (`subjects.subject`, `INTEGER`/`REAL` timestamps) and legacy (`subjects.comment`) schemas.
    - Supports `list_mailboxes`, `search_messages`, `read_message`, and `read_thread` (`conversation_id`), hydrating full RFC 5322 bodies from `.emlx` / `.partial.emlx` files via the shared bounded MIME sanitizer with canonicalized symlink-safe path containment and single-pass deadline-bounded batch walks.
  - Strictly read-only: rejects `ek:` calendar/task-list IDs on write tools and returns `UnsupportedCapability` for writes against `macos_native` and `macos_mail_app`.
  - Cross-platform offline integration test suite (`tests/macos.rs`) covering SQLite `Envelope Index` queries, `.emlx` parsing & symlink-escape defenses, `EventKit`/`Contacts` normalizers, and MCP write-gate rejections.

## [0.4.0] - 2026-12-08

### Added
- **Linux Evolution Data Server (EDS) Local Cache Adapter (`--eds` / `[discovery] evolution_data_server = true`):**
  - Pure-Rust `zbus` D-Bus adapter (`src/eds/{mod,catalog,ini,sexp,dbus,dbus_conn}.rs`) querying `evolution-source-registry` (`Sources5`), `evolution-calendar-factory` (`Calendar8`), and `evolution-addressbook-factory` (`AddressBook10`) with dynamic versioned bus-name resolution and zero C `libedataserver`/`glib` build dependencies.
  - Strictly read-only, token-blind, and offline-capable Calendar (`list_calendars`, `list_events`) and Contacts (`search_contacts`, `get_contact`) queries: accelerates GNOME Online Accounts with instant local cache lookups (falling back seamlessly to direct CalDAV/CardDAV when EDS is unavailable or an explicit `http(s)://` CalDAV URL is passed) and exposes local/standalone EDS sources under `eds_local` (`AccountSource::EvolutionDataServer`) subject to `allow_accounts`/`deny_accounts`.
  - Full RFC 5545 recurring event parity in EDS via ±24h boundary-padded `occur-in-time-range?` queries plus batched `uid?` hydration for detached `RECURRENCE-ID` overrides (moved, cancelled, and `RANGE=THISANDFUTURE` instances) fed through the shared recurrence expander.
  - Strict fail-closed hardening: S-expression string escaping, D-Bus backend target validation, pre-deserialization wire message and cumulative 16 MiB payload budgets, sticky fail-closed `GKeyFile` INI & ancestor-chain resolution, GOA `CalendarDisabled`/`ContactsDisabled` enforcement, exclusion of cross-account `BackendName=contacts` (Birthdays) calendars from `eds_local`, and `folio-mcp doctor --eds` readiness reporting.
  - Hardened MCP write tool argument validation (`src/mcp/{write_tools,write_schemas}.rs`): enforces `reject_unknown_keys`, typed/bounded `args` helpers, non-zero IMAP UIDs, and case-insensitive rejection of read-only `eds:` calendar IDs before resolving credentials.

## [0.3.0] - 2026-12-08

### Added
- **Recurring iCalendar event expansion (`RRULE` / `RDATE` / `EXDATE` / `RECURRENCE-ID`):**
  - Pure-Rust RFC 5545 recurrence expander (`src/caldav/{datetime,rrule,recurrence}.rs`) supporting `DAILY`, `WEEKLY`, `MONTHLY`, and `YEARLY` frequencies with `INTERVAL`, `COUNT`, `UNTIL`, `BYDAY` (including ordinals like `2TU` and `-1FR`), `BYMONTHDAY` (including `-1` last-day-of-month), `BYMONTH`, `BYSETPOS`, and `WKST`.
  - Pure-Rust IANA timezone resolution (`chrono-tz` plus common Windows TZID aliases) preserving local wall-clock meeting times across Spring/Fall DST transitions and sorting mixed-timezone events chronologically in `list_events`.
  - Support for `DURATION`, `EXDATE`, `RDATE`, and `RECURRENCE-ID` overrides (rescheduled, modified, cancelled, and `RANGE=THISANDFUTURE` instances), exposing optional `recurrence_id` on `CalendarEvent`.
  - O(1) period fast-forward for multi-year unbounded series plus strict iteration and collection bounds to prevent CPU/memory DoS.

## [0.2.7] - 2026-12-08

### Security & Reliability
- Hardened MCP JSON-RPC 2.0 framing (`src/mcp/{mod,response}.rs`): validates `jsonrpc == "2.0"`, distinguishes absent `id` notifications from `id: null` / non-scalar / oversized IDs, handles bounded batches (rejecting `[]` and >16 items) with headroom for worst-case escaped request IDs, negotiates `initialize` `protocolVersion`, and enforces a hard 1 MiB outbound response frame ceiling (including trailing newline) with compact-JSON fallback.
- Centralized outbound MCP error sanitization (`src/mcp/response.rs`): scrubs `Authorization`/`Bearer`/`Basic` headers, strips control and invisible Unicode characters, caps error text at 512 chars, and removes raw `serde_json` payload reflections from `-32700` parse errors.
- Enforced strict schema/type/length validation before account/credential resolution across all 11 MCP read tools (`src/mcp/{args,tools}.rs`): rejects non-object `arguments`, unknown keys (`additionalProperties: false`), wrong-type optionals, `limit < 1`, zero `uid`/`thread_id`, and oversized query strings, plus an aggregate 64,000-char multi-item body budget.
- Hardened CI & publishing workflows and scripts (`.github/workflows/{ci,publish-docs,publish-wiki}.yml`, `scripts/check-file-sizes.sh`): least-privilege `contents: read` / deploy-only Pages permissions, `persist-credentials: false`, ephemeral `GIT_CONFIG_*` `extraheader` auth for wiki publishing (removing tokens from remote URLs/argv), and Bash 3.2-compatible, fail-closed `check-file-sizes.sh` counting files without trailing newlines accurately.

## [0.2.6] - 2026-12-08

### Security & Reliability
- Hardened HTTP, WebDAV XML, and Google Tasks JSON error redaction (`src/webdav/{mod,redact,xml}.rs`, `src/tasks/{mod,write}.rs`): redacts active OAuth2 tokens, passwords, and Basic credentials (including JSON/HTML/URL-escaped forms and truncated prefixes) plus generic `Authorization`/`Proxy-Authorization`/`Bearer`/`Basic` headers across all non-2xx HTTP errors and malformed XML/JSON parse errors, bounded to a single 240-char sanitized line.
- Hardened WebDAV XML & href parsing (`src/webdav/{mod,xml}.rs`): enforced `MAX_XML_DEPTH = 64`, rejected `DOCTYPE`, eliminated O(N²) `<comp>` scanning, capped responses/resource types/components, and enforced `MAX_HREF_BYTES = 2048` on raw and percent-expanded URLs.
- Hardened CalDAV & ICS parsing (`src/caldav/{mod,ics}.rs`, `src/webdav/content_line.rs`): streaming BOM-aware 512 KiB-capped line unfolding and RFC 5545 quote-aware `:`/`;` parsing, case-insensitive `TZID`/`VALUE`/`CN`/`mailto:` handling, RFC 4791/5545 event query window validation, cross-response `MAX_COLLECTED_CALDAV_ITEMS = 4096` caps, and full metadata sanitization/bounds.
- Hardened CardDAV & vCard parsing (`src/carddav/{mod,query,budget,vcard}.rs`): fail-closed cross-origin/oversized href dropping, RFC 6352 `<card:filter/>` + `Depth: 0` multiget compliance, status-scoped fallback (propagating 401/403/429/5xx without fallback), cumulative 16 MiB / 64-request `CardDavBudget`, structured `N`/`ORG` unescaped-semicolon splitting, and capped/sanitized contact fields without O(N²) dedup.
- Added bounded `nextPageToken` pagination (max 20 pages with cycle guard), `maxResults` clamping (`1..=100`), zero-limit short-circuiting, and metadata sanitization to Google Tasks (`src/tasks/mod.rs`).

## [0.2.5] - 2026-12-08

### Security & Reliability
- Hardened IMAP token-blindness: compiled out `async-imap` `log::trace!` wire dumps (`log` `max_level_debug`), disabled `tracing-subscriber`'s `tracing-log` bridge, added `async_imap=off` `EnvFilter` defense-in-depth, and bounded/sanitized all `async-imap` parse/status error buffers before MCP output.
- Hardened IMAP protocol framing and read-only correctness (`src/mail/{protocol,fetch,search,mutf7}.rs`):
  - Enforced matching tagged `OK` verification (failing closed on `NO`/`BAD`/premature EOF), merged split `FETCH` frames per UID, rejected UID-less frames, and populated Gmail `X-GM-THRID` into `thread_id`.
  - Added RFC 3501 Modified UTF-7 mailbox codec, RFC 6855 `ENABLE UTF8=ACCEPT` negotiation, RFC 3501 `CHARSET UTF-8` synchronizing literals / `LITERAL+`/`LITERAL-` non-ASCII search support, strict `YYYY-MM-DD` date validation, and safe Gmail operand quoting.
- Hardened IMAP wire transport (`src/mail/{transport,stream,frame_guard,frame_data,frame_utf8}.rs`):
  - Enforced per-operation byte budgets (4–64 MiB), single overall `timeout_at` deadlines, bounded search header fetches (`<0.65536>`), and `HARD_MAX_RESULTS` clamping.
  - Added O(1)-memory `ImapFrameGuard` defending against forged oversized IMAP literals (including inside `[BADCHARSET]`), `imap-proto` `Outcome::parse` UTF-8 boundary panics, `INTERNALDATE NIL` unwrap panics, `* METADATA` non-UTF-8 panics, and deeply nested `BODYSTRUCTURE` parenthesis stack overflows.
- Hardened MIME parsing (`src/mail/mime.rs`, `tests/mail_mime.rs`): single-pass bounded `MessageParser` limits (2 MiB raw cap, depth 16, 256 parts), HTML-only routing through `html_to_plain_text` skipping leading inline media parts, and single-line sanitization + bounds across all headers, recipients, attachments, flags, labels, and IMAP `LIST` metadata.

## [0.2.4] - 2026-12-08

### Security & Reliability
- Hardened HTML-to-plain-text prompt-injection sanitization (`src/sanitize/`): linear-time HTML5 comment/RCDATA/RAWTEXT/script-double-escaped and SVG/MathML foreign-content stripping, Unicode Tag (`U+E0000..=U+E007F`) and invisible format/bidi stripping, and 512 KiB extraction cap (`tests/sanitize.rs`).
- Validated CalDAV/CardDAV base URLs (`validate_dav_base_url`) to require TLS (allowing `http://` only on loopback hosts) and forbid embedded userinfo before fetching GOA or OS keyring credentials.
- Hardened account discovery and lookup (`AccountManager::find_account`): exact trimmed account ID precedence over email and fail-closed rejection of empty or ambiguous account selectors.
- Bounded Linux GNOME Online Accounts (`zbus`) session connect and D-Bus calls with a 15-second timeout and avoided opening a session bus when `GoaAuthKind::None`.
- Hardened OS keyring lookups (`src/keyring_store.rs`): fallible OS worker thread spawn, 15-second async timeout with an atomic RAII-guarded in-flight worker cap (max 4), and `NoEntry`-only fallback between services.
- Hardened config loading (`src/config.rs`) and CLI `secret set/delete` (`src/main.rs`): `#[serde(deny_unknown_fields)]`, fail-closed handling on broken symlinks/directories/FIFOs/unreadable files, 1 MiB config size bound, 4 KiB stdin secret cap, and strict account ID / control-character validation.

## [0.2.3] - 2026-12-08

### Fixed
- Reset `$global:LASTEXITCODE = 0` and exit cleanly after the expected non-zero negative `-Version` guard check in `.github/workflows/test-install-scripts.yml` so GitHub Actions' `shell: pwsh` step does not inherit the expected failure exit code.

## [0.2.2] - 2026-12-08

### Added
- Dispatch-only cross-platform install script verification workflow (`.github/workflows/test-install-scripts.yml`) exercising `scripts/install.sh` (Linux `x86_64`, Linux `aarch64`, macOS `aarch64`) and `scripts/install.ps1` (Windows `x86_64` under both Windows PowerShell 5.1 and PowerShell 7) across fresh install, zero-Rust in-place upgrade, idempotent already-up-to-date re-run, `--force`/`-Force` reinstall, and optional `--from-source` modes.
- Static regression test verifying `test-install-scripts.yml` remains dispatch-only and free of workflow input injection.

## [0.2.1] - 2026-12-08

### Added
- Smart in-place update support in `scripts/install.sh` and `scripts/install.ps1`: re-running the one-line installer detects the currently installed `folio-mcp` version, updates it in place to the latest tagged release, or skips downloading cleanly when already up to date.
- `--force` (`install.sh`) and `-Force` (`install.ps1`) flags to force re-downloading and reinstalling even when the installed version already matches the target release.
- Safer Windows in-place binary replacement (`Install-BinaryAtomic` with staged swap, rollback on failure, and stale `.old` cleanup) and unique `mktemp` staging on Unix.
- Optional `GH_TOKEN` / `GITHUB_TOKEN` support for GitHub Releases API lookups (passed via `curl -K -` stdin on Unix so tokens never appear in process argv, with automatic unauthenticated fallback if auth fails).
- Offline regression tests covering up-to-date short-circuiting, in-place upgrades, `--force` reinstalls, stdin token passing + fallback, and Windows PowerShell 5.1 / 7 atomic replacement helpers.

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
