# folio-mcp

**folio-mcp** is a lightweight, pure-Rust, **token-blind, read-only-by-default** Model Context Protocol (MCP) server that gives AI coding and assistant agents safe access to your **system Mail, Calendar, Contacts, and Tasks**.

Instead of registering cloud OAuth apps that expire every 7 days or pasting plaintext email passwords into JSON config files, `folio-mcp` bridges your desktop's native account store (starting with **GNOME Online Accounts** on Linux) and standard open protocols (**IMAP**, **CalDAV**, **CardDAV**, and native OS keyrings) behind a single cross-platform stdio MCP server.

## Documentation

- **[[Setup & Configuration|setup]]** — Installing `folio-mcp`, zero-config GNOME Online Accounts on Linux, manual `config.toml` + OS keyring on macOS/Windows/Linux, and MCP client configs (`agy`, Claude, Codex, Redstart).
- **[[MCP Tool Reference|tools]]** — All 11 read-only MCP tools (`list_accounts`, Mail, Calendar, Contacts, Tasks), arguments, and Gmail `X-GM-RAW` search tips.
- **[[Architecture & Protocols|architecture]]** — Pure-Rust module layout, `zbus` D-Bus discovery, `async-imap` + `rustls`, CalDAV/CardDAV `PROPFIND` + `multiget` fallback, and Google Tasks integration.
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
