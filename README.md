<p align="center">
  <img src="assets/logo.png" alt="folio-mcp BeOS-style isometric logo" width="140" height="140">
</p>

<h1 align="center">folio-mcp</h1>

<p align="center">
  A lightweight, pure-Rust, <strong>token-blind, read-only-by-default</strong> Model Context Protocol (MCP) server for your <strong>system Mail, Calendar, Contacts, and Tasks</strong>.
</p>

<p align="center">
  <a href="https://folio-mcp.westness.cc">Website</a> ·
  <a href="https://github.com/bradwestness/folio-mcp/wiki">Wiki</a> ·
  <a href="https://folio-mcp.westness.cc/api/">Rust API Docs</a> ·
  <a href="ROADMAP.md">Roadmap</a>
</p>

Instead of setting up fragile cloud OAuth apps or pasting plaintext email passwords into JSON config files, `folio-mcp` bridges your desktop's native account store (starting with **GNOME Online Accounts** on Linux) and standard open protocols (**IMAP**, **CalDAV**, **CardDAV**, and OS keyrings) behind a single cross-platform MCP tool surface.

## Features

- **Zero-config Linux desktop accounts:** Auto-discovers Google, Nextcloud, Microsoft 365, and generic IMAP/CalDAV/CardDAV accounts already signed into **GNOME Online Accounts** (`org.gnome.OnlineAccounts`) or **KDE Plasma** (`KAccounts` + `signond` and `Akonadi` + `KWallet 6/5`) over pure-Rust `zbus`, with optional instant offline Calendar & Contacts queries via **Evolution Data Server** (`--eds` or `[discovery] evolution_data_server = true`).
- **Native macOS backends:** Zero-config Calendar, Reminders, and Contacts discovery via **`EventKit`** and **`Contacts.framework`** (`macos_native`), plus an optional read-only **Apple Mail.app** `Envelope Index` + `.emlx` reader (`--macos-mail-app` or `[discovery] macos_mail_app = true`).
- **Native Windows Classic Outlook COM backend:** Optional read-only local COM (`Outlook.Application`) adapter for Mail, Calendar, Contacts, and Tasks on Windows (`--windows-outlook` or `[discovery] windows_outlook = true`), alongside universal IMAP/CalDAV/CardDAV + Windows Credential Manager.
- **Universal open-protocol core:** Works on any OS with manual accounts configured in `~/.config/folio-mcp/config.toml` and secrets stored safely in the native OS keyring (Linux Secret Service, macOS Keychain, Windows Credential Manager).
- **Gmail-native IMAP search:** Uses `AUTHENTICATE XOAUTH2` and Gmail's `X-GM-RAW` / `X-GM-THRID` / `X-GM-LABELS` IMAP extensions when available, with standard IMAP `SEARCH` fallback for every other provider.
- **Unified PIM toolset (11 read-only tools + 8 opt-in write tools):**
  - Read-only (always enabled): `list_accounts`, `list_mailboxes`, `search_messages`, `read_message`, `read_thread`, `list_calendars`, `list_events`, `search_contacts`, `get_contact`, `list_task_lists`, `list_tasks`
  - Opt-in writes (disabled by default; enable selectively via `--allow-drafts`, `--allow-triage`, `--allow-calendar-writes`, `--allow-contact-writes`, `--allow-task-writes`, `--allow-safe-writes`, or `--allow-send`): `create_draft`, `triage_message`, `create_event`, `delete_event`, `create_contact`, `create_task`, `complete_task`, `send_email`
- **Stdio & localhost Streamable HTTP transports:** Run over MCP `stdio` (default) or start loopback Streamable HTTP (`folio-mcp serve --http 127.0.0.1:8787`) with DNS-rebinding protection and optional constant-time Bearer auth for sharing one host's accounts with trusted tailnet MCP clients (such as Redstart or `tailscale serve`).
- **Safety-first by design:**
  - Opens IMAP mailboxes strictly with `EXAMINE` (read-only—never marks messages read or deletes mail).
  - Strictly token-blind: OAuth tokens and passwords never enter tool outputs, stdout, or logs.
  - Strips hidden HTML/control characters and bounds returned message sizes to reduce prompt-injection exposure.

## Quick Start

### One-Command Install or Update (Latest Tagged Release)

User-level install — no `sudo`, Administrator elevation, or Rust toolchain required. Downloads the latest GitHub Release binary and verifies its SHA-256 checksum against `SHA256SUMS.txt`. **Re-run the same command anytime to update an existing install in place** (if you are already on the latest tagged release, it exits cleanly without re-downloading; pass `--force` / `-Force` to reinstall):

**Homebrew (macOS & Linux):**

```bash
brew install bradwestness/tap/folio-mcp
```

**Linux & macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/bradwestness/folio-mcp/main/scripts/install.sh | bash
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/bradwestness/folio-mcp/main/scripts/install.ps1 | iex
```

*(Prefer building from source or pinning a version? Pass `--from-source` / `-FromSource`, `--version vX.Y.Z` / `-Version vX.Y.Z`, or `--force` / `-Force`.)*

### Verify & Run

```bash
# Inspect discovered accounts and check backend readiness (prints no secrets)
folio-mcp doctor
folio-mcp accounts

# Run the MCP stdio server (add --eds on Linux or --macos-mail-app on macOS for local cache readers)
folio-mcp serve

# Or run the optional localhost Streamable HTTP MCP server (strictly loopback-only)
export FOLIO_MCP_HTTP_TOKEN="$(openssl rand -hex 32)"
folio-mcp serve --http 127.0.0.1:8787
```

### MCP Client Configuration

Add `folio-mcp` to any MCP-compatible client (`agy`, Claude Desktop / Code, Codex, OpenCode, etc.):

```json
{
  "mcpServers": {
    "folio": {
      "command": "/path/to/folio-mcp",
      "args": ["serve"]
    }
  }
}
```

### Optional Manual Accounts (`~/.config/folio-mcp/config.toml`)

Manual accounts work on Linux, macOS, and Windows without GNOME Online Accounts. Store passwords in your OS keyring rather than in the config file:

```bash
folio-mcp secret set fastmail --service imap
folio-mcp secret set fastmail --service caldav
```

```toml
[safety]
max_results = 25
max_body_chars = 16000

[[accounts]]
id = "fastmail"
name = "Fastmail"
email = "you@fastmail.com"
imap_host = "imap.fastmail.com"
imap_port = 993
imap_username = "you@fastmail.com"
caldav_url = "https://caldav.fastmail.com/dav/calendars/user/you@fastmail.com/"
carddav_url = "https://carddav.fastmail.com/dav/addressbooks/user/you@fastmail.com/"
```

## Development & Verification

```bash
./scripts/check-file-sizes.sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

MIT — see [LICENSE](LICENSE).
