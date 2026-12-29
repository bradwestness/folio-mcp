# Setup & Configuration

## Installing

### One-Command Install or Update (Recommended)

Installs the latest SHA-256-verified GitHub Release binary into user space (no `sudo`, Administrator rights, or Rust toolchain required). Re-running the same command detects an existing installation, updates it in place to the latest tagged release, or skips downloading if you are already up to date (pass `--force` / `-Force` to reinstall):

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

### Building From Source

Requires a recent Rust toolchain (Edition 2024). No OpenSSL, Node.js, or C GNOME/GLib development libraries are needed.

```bash
git clone https://github.com/bradwestness/folio-mcp.git
cd folio-mcp
cargo build --release
install -Dm755 target/release/folio-mcp ~/.local/bin/folio-mcp
```

## Linux (GNOME Online Accounts — Zero Config)

If you sign into Google, Nextcloud, Microsoft 365, or generic IMAP/CalDAV accounts in **GNOME Settings → Online Accounts**, `folio-mcp` discovers them automatically over your user D-Bus session bus (`org.gnome.OnlineAccounts`):

```bash
folio-mcp doctor
```

Expected output:

```text
folio-mcp doctor (os: linux)
  - GNOME Online Accounts (D-Bus): OK (2 account(s) found)
  - Manual Config Accounts: 0 configured

Discovered accounts (2):
  * account_... [google] — Google (you@gmail.com) (capabilities: mail, calendar, contacts, tasks)
```

> **Note:** GNOME Online Accounts stores refresh tokens in your unlocked desktop keyring (`oo7-daemon` / `gnome-keyring`). After a cold reboot, log into your desktop session once to unlock the keyring; once unlocked, token refresh continues working even while your screen is locked.
>
> For instant offline Calendar & Contacts queries on Linux, you can also opt into the **Evolution Data Server** local cache reader via `--eds` or `[discovery] evolution_data_server = true`.

## Linux (KDE Plasma KAccounts & Akonadi — Zero Config)

On KDE Plasma desktops, `folio-mcp` automatically discovers accounts from both **KDE Online Accounts (`KAccounts`)** (`~/.config/libaccounts-glib/accounts.db` with on-demand `signond` D-Bus auth using `NoUserInteractionPolicy`) and **Akonadi** (`akonadi_imap_resource_*rc`, `akonadi_davgroupware_resource_*rc`, `mailtransports` with non-blocking `KWallet 6/5` D-Bus lookup).

- Enabled by default (`[discovery] kde_accounts = true`) and exits immediately with zero overhead on non-KDE systems.
- Strictly non-blocking: locked `KWallet` wallets and expired `signond` tokens fail cleanly with a diagnostic message instead of popping up GUI unlock or browser dialogs.
- Check status anytime with `folio-mcp doctor` (reports discovered KDE accounts and `KWallet` open/locked state without printing secrets).

## macOS (EventKit, Contacts.framework, and Optional Mail.app)

On macOS, `folio-mcp` automatically discovers Calendar, Reminders, and Contacts via `EventKit` and `Contacts.framework` (`macos_native`, enabled by default) once you grant permission in **System Settings → Privacy & Security**. For read-only local Apple Mail.app access (`Envelope Index` + `.emlx`), opt in via `--macos-mail-app` or `[discovery] macos_mail_app = true` (requires Full Disk Access).

## Windows (Credential Manager and Optional Classic Outlook COM)

Manual IMAP, CalDAV, and CardDAV accounts work out of the box on Windows using `%APPDATA%\folio-mcp\config.toml` and **Windows Credential Manager** (`folio-mcp secret set`). If you use **Classic Outlook for Windows**, you can also opt into the strictly read-only local COM adapter (`windows_outlook`) via `--windows-outlook` or `[discovery] windows_outlook = true` to query Mail, Calendar (`olk:` IDs), Contacts, and Tasks without storing any extra credentials.

## Cross-Platform Manual Accounts (Linux, macOS, Windows)

You can connect any standard IMAP, CalDAV, or CardDAV provider (Fastmail, iCloud, Nextcloud, Radicale, Proton Bridge, Dovecot) on any OS using `~/.config/folio-mcp/config.toml` (macOS: `~/Library/Application Support/folio-mcp/config.toml`, Windows: `%APPDATA%\folio-mcp\config.toml`).

### 1. Store Passwords in the OS Keyring

Never put passwords in `config.toml`. Use `folio-mcp secret set`, which reads from `stdin` (never CLI arguments) and stores secrets in Linux Secret Service, macOS Keychain, or Windows Credential Manager:

```bash
printf '%s' "$FASTMAIL_APP_PASSWORD" | folio-mcp secret set fastmail --service imap
printf '%s' "$FASTMAIL_APP_PASSWORD" | folio-mcp secret set fastmail --service caldav
```

If `caldav` or `carddav` uses the same app password as `imap`, `folio-mcp` automatically falls back to the `imap` keyring entry when no separate `caldav`/`carddav` secret is stored.

### 2. Configure `config.toml`

```toml
[safety]
max_results = 25
max_body_chars = 16000

[discovery]
gnome_online_accounts = true
# Optional allowlist / denylist (matches account ID or email case-insensitively):
# allow_accounts = ["you@gmail.com", "fastmail"]
# deny_accounts = ["work@company.com"]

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

## Wiring Into MCP Clients

### Antigravity (`~/.gemini/config/mcp_config.json`) / Claude / Codex / OpenCode

```json
{
  "mcpServers": {
    "folio": {
      "command": "/home/you/.local/bin/folio-mcp",
      "args": ["serve"]
    }
  }
}
```

Pass `--config /path/to/custom.toml` in `args` if you want a scoped configuration (for example, exposing only a personal account to a morning-briefing cron schedule while hiding work accounts).

### Optional Localhost Streamable HTTP Mode (Redstart / Tailscale Serve)

To share one workstation's desktop accounts with a trusted local proxy or tailnet MCP hub (such as Redstart), run `folio-mcp serve --http`:

```bash
# Store a shared bearer token in a mode-600 file or pass via FOLIO_MCP_HTTP_TOKEN
openssl rand -hex 32 > ~/.config/folio-mcp/http-token
chmod 600 ~/.config/folio-mcp/http-token

folio-mcp serve --http 127.0.0.1:8787 --http-token-file ~/.config/folio-mcp/http-token
```

Optional defaults can also be declared under `[http]` in `~/.config/folio-mcp/config.toml` (never store plaintext tokens inline in `config.toml` — reference a `token_file` path or set `FOLIO_MCP_HTTP_TOKEN`):

```toml
[http]
bind = "127.0.0.1:8787"
path = "/mcp"
token_file = "/home/you/.config/folio-mcp/http-token"
# Optional extra Host headers when reverse-proxied behind tailscale serve:
allowed_hosts = ["workstation.tailnet.ts.net"]
```

- **Endpoints:** `POST /mcp` (Streamable HTTP JSON-RPC 2.0) and `GET /healthz` (read-only liveness probe returning service name and version only).
- **Loopback-only:** `folio-mcp` strictly refuses non-loopback bind addresses (`0.0.0.0`, LAN IPs). Expose across a tailnet only via a TLS-terminating reverse proxy such as `tailscale serve` or Redstart's MCP Hub proxy.
