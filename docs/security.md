# Security & Privacy Model

Connecting an AI agent to personal email and calendars carries real risk—both credential exposure and indirect prompt injection from external senders. `folio-mcp` bakes strict guardrails into every layer.

## 1. Token-Blind Architecture

- OAuth2 access tokens and keyring passwords are wrapped in `SecretString` (`src/sanitize.rs`), whose `Debug` impl prints `SecretString([REDACTED])` and which intentionally does **not** implement `Serialize`.
- Tokens are fetched on demand from `org.gnome.OnlineAccounts` (D-Bus) or the native OS keyring only at the moment a protocol client opens a connection, never written to disk by `folio-mcp`, and never returned in MCP tool outputs.
- All diagnostic logging goes strictly to `stderr`; `stdout` carries only MCP JSON-RPC 2.0 frames.

## 2. Strictly Read-Only by Default

Because Google's IMAP `XOAUTH2` scope (`https://mail.google.com/`) is all-or-nothing at the OAuth layer, **`folio-mcp` itself enforces the read-only safety boundary**:

- Every IMAP mailbox open in read tools uses `EXAMINE` (read-only), never `SELECT`.
- Every header/body fetch uses `BODY.PEEK[...]` so reading messages never sets `\Seen`.
- All write tools (`create_draft`, `triage_message`, `create_event`, `delete_event`, `create_contact`, `create_task`, `complete_task`, `send_email`) are **disabled by default**, omitted from `tools/list`, and rejected at dispatch time with `WriteDisabled` unless the matching scope is explicitly enabled via CLI flags or `[writes]` in `config.toml`.
- Outbound email sending (`--allow-send` / `writes.send`) is kept separate even from `--allow-safe-writes`, advertises `destructiveHint: true`, enforces TLS (implicit TLS 465 or mandatory `STARTTLS` 587), and validates all envelope/header addresses against CR/LF/NUL injection.
- All default CalDAV/CardDAV/Tasks read requests are read-only `PROPFIND`, `REPORT`, and `GET` calls.

## 3. Prompt-Injection Hygiene & Bounds

External emails and calendar invites are untrusted input:

- **HTML stripping:** `<script>`, `<style>`, and `<head>` blocks are dropped before returning plain text.
- **Hidden-text scrubbing:** Zero-width spaces, soft hyphens, and Unicode bidi-override characters (`U+200B..=U+200F`, `U+202A..=U+202E`, `U+2060..=U+206F`, `U+FEFF`) are stripped.
- **Hard output ceilings:** Result counts are clamped to `1..=100` (default `25`) and message/event/note bodies are clamped to `256..=64,000` characters (default `16,000`).
- **Attachment safety:** Only attachment metadata (filename, MIME type, byte size) is returned—never raw binary payloads.
- **Protocol hardening:** IMAP query terms strip CR/LF and control characters via `imap_quote`, WebDAV XML values are escaped via `xml_escape`, and plaintext non-TLS IMAP connections are refused.

## 4. Scoped Account Access

Use `[discovery]` in `config.toml` to restrict which accounts an agent or scheduled cron job can see:

```toml
[discovery]
allow_accounts = ["personal@gmail.com"]
```

Combining `--config` with per-schedule MCP definitions lets you attach personal mail/calendar to a daily briefing without exposing corporate accounts to coding agents.
