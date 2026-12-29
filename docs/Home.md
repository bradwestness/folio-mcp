# folio-mcp

**folio-mcp** is a lightweight, pure-Rust, **token-blind, read-only-by-default** Model Context Protocol (MCP) server that gives AI coding and assistant agents safe access to your **system Mail, Calendar, Contacts, and Tasks**.

Instead of registering cloud OAuth apps that expire every 7 days or pasting plaintext email passwords into JSON config files, `folio-mcp` bridges your desktop's native account stores (**GNOME Online Accounts**, **KDE Plasma `KAccounts`/`Akonadi`**, optional Linux **Evolution Data Server**, native **macOS `EventKit`/`Contacts`/`Mail.app`**, and optional **Windows Classic Outlook COM**) and standard open protocols (**IMAP**, **SMTP**, **CalDAV**, **CardDAV**, and native OS keyrings) behind a single cross-platform MCP server over **stdio** or localhost **Streamable HTTP**.

## Documentation

- **[[Setup & Configuration|setup]]** — Installing `folio-mcp`, zero-config Linux (GNOME Online Accounts, KDE Plasma, optional EDS), macOS (`EventKit`/`Contacts`/Mail.app), Windows (Classic Outlook COM + Credential Manager), manual `config.toml` + OS keyring, and stdio/HTTP MCP client configs (`agy`, Claude, Codex, Redstart).
- **[[MCP Tool Reference|tools]]** — All 11 read-only MCP tools (`list_accounts`, Mail, Calendar, Contacts, Tasks), 8 opt-in write tools, arguments, and Gmail `X-GM-RAW` search tips.
- **[[Architecture & Protocols|architecture]]** — Pure-Rust module layout, `zbus` D-Bus discovery (GOA, KDE, EDS), macOS/Windows native adapters, `async-imap` + `rustls`, CalDAV/CardDAV `PROPFIND` + `multiget` fallback, and Google Tasks integration.
- **[[Security & Privacy Model|security]]** — Token-blind credential handling, IMAP `EXAMINE` + `BODY.PEEK[]` read-only guarantees, `SecretString` redaction, prompt-injection sanitization, and account allow/deny lists.

## Quick Verification

```bash
# Check OS account discovery and backend readiness (prints no secrets)
folio-mcp doctor

# List discovered accounts and enabled capabilities as JSON
folio-mcp accounts

# Start the stdio MCP JSON-RPC 2.0 server
folio-mcp serve
```
