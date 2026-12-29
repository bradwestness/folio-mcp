# MCP Tool Reference

`folio-mcp` exposes **11 read-only MCP tools by default** (plus **8 opt-in write tools**, disabled unless explicitly unlocked per scope) over stdio or localhost Streamable HTTP JSON-RPC 2.0. Every read-only tool advertises:

```json
{
  "readOnlyHint": true,
  "destructiveHint": false,
  "idempotentHint": true,
  "openWorldHint": true
}
```

All tools accept either the stable account `id` (e.g. `account_1783295159_0`, `fastmail`) **or** the account's `email` address in the `account` parameter.

## Discovery

### `list_accounts`
Lists all permitted accounts across GNOME Online Accounts, KDE Plasma (`KAccounts` & `Akonadi`), optional Evolution Data Server, macOS (`EventKit`/`Contacts`/Mail.app), optional Windows Classic Outlook COM, and `config.toml`, along with enabled capabilities (`mail`, `calendar`, `contacts`, `tasks`). Never returns tokens or passwords.

- **Arguments:** none

## Mail (IMAP)

### `list_mailboxes`
Lists IMAP folders/labels (`INBOX`, `[Gmail]/All Mail`, custom folders, etc.).

- `account` *(string, required)* — Account ID or email

### `search_messages`
Searches messages in a mailbox using read-only `EXAMINE` and `BODY.PEEK[HEADER.FIELDS ...]`. Returns newest-first summaries (`uid`, `subject`, `from`, `to`, `date`, `flags`, `labels`, `message_id`).

- `account` *(string, required)*
- `mailbox` *(string, optional, default `"INBOX"`)*
- `query` *(string, optional)* — When Gmail's `X-GM-EXT-1` capability is advertised, passed directly to Gmail `X-GM-RAW` (supporting syntax like `newer_than:7d has:attachment label:receipts`); otherwise mapped to standard IMAP `TEXT`.
- `from` *(string, optional)* — Sender filter
- `subject` *(string, optional)* — Subject filter
- `since` *(string, optional)* — `YYYY-MM-DD` lower date bound
- `unread_only` *(boolean, optional, default `false`)*
- `limit` *(integer `1..=100`, optional)*

### `read_message`
Fetches and parses a single RFC 5322 message by IMAP UID using `EXAMINE` + `BODY.PEEK[]` (never flips `\Seen`). Returns sanitized plain-text body, headers, and attachment metadata (filenames, MIME types, sizes—never raw binary dumps).

- `account` *(string, required)*
- `mailbox` *(string, optional, default `"INBOX"`)*
- `uid` *(integer, required)* — IMAP UID from `search_messages`

### `read_thread`
Reads all messages matching a numeric Gmail thread ID (`X-GM-THRID`) in chronological order.

- `account` *(string, required)*
- `mailbox` *(string, optional, default `"INBOX"`)*
- `thread_id` *(string, required)*
- `limit` *(integer `1..=50`, optional)*

## Calendar (CalDAV)

### `list_calendars`
Discovers all CalDAV calendars accessible on the account (`id`, `name`, `description`, supported components).

- `account` *(string, required)*

### `list_events`
Queries `VEVENT` entries within `[start, end]` using CalDAV `calendar-query` `REPORT` and expands recurring series (`RRULE`, `RDATE`, `EXDATE`, `RECURRENCE-ID`, `DURATION`, and IANA timezone DST rules) into concrete occurrences sorted chronologically.

- `account` *(string, required)*
- `calendar_id` *(string, optional)* — Defaults to the first `VEVENT`-capable calendar
- `start` *(string, optional)* — RFC 3339 timestamp or `YYYY-MM-DD` (defaults to current UTC time)
- `end` *(string, optional)* — RFC 3339 timestamp or `YYYY-MM-DD` (defaults to `start + 7 days`)
- `limit` *(integer `1..=100`, optional)*

## Contacts (CardDAV)

### `search_contacts`
Searches contacts across discovered CardDAV address books by name, email, phone, organization, or title. Automatically falls back from `addressbook-query` to RFC 6352 `PROPFIND Depth: 1` + `addressbook-multiget` for Google CardDAV compatibility.

- `account` *(string, required)*
- `query` *(string, optional)* — Case-insensitive substring filter
- `limit` *(integer `1..=100`, optional)*

### `get_contact`
Fetches a single contact by `UID` or exact email address.

- `account` *(string, required)*
- `contact_id` *(string, required)*

## Tasks (Google Tasks & CalDAV `VTODO`)

### `list_task_lists`
Lists Google Tasks lists (for Google GOA accounts) or CalDAV `VTODO` collections.

- `account` *(string, required)*

### `list_tasks`
Lists tasks within a task list.

- `account` *(string, required)*
- `list_id` *(string, optional)* — Defaults to the first task list
- `include_completed` *(boolean, optional, default `false`)*
- `limit` *(integer `1..=100`, optional)*

## Opt-In Write Tools (Disabled by Default)

Write tools are **omitted from `tools/list` and rejected at runtime** unless their corresponding scope is explicitly enabled via CLI flags (`folio-mcp serve --allow-...`) or `[writes]` in `config.toml`:

| Scope Flag / Config | Tools Exposed | Notes |
| :--- | :--- | :--- |
| `--allow-drafts` / `writes.drafts` | `create_draft` | Saves a plain-text draft via IMAP `APPEND` (`\Draft \Seen`); never sends. |
| `--allow-triage` / `writes.triage` | `triage_message` | Reversible `mark_read`, `mark_unread`, `star`, `unstar`, `archive`, or `add_label`. |
| `--allow-calendar-writes` / `writes.calendar` | `create_event`, `delete_event` | CalDAV `PUT` (`If-None-Match: *`) / `DELETE`. |
| `--allow-contact-writes` / `writes.contacts` | `create_contact` | CardDAV `PUT` vCard 3.0 (`If-None-Match: *`). |
| `--allow-task-writes` / `writes.tasks` | `create_task`, `complete_task` | Google Tasks REST `POST`/`PATCH` or CalDAV `VTODO` `PUT`. |
| `--allow-safe-writes` | *(all of the above)* | Convenience flag keeping outbound `send_email` **OFF**. |
| `--allow-send` / `writes.send` | `send_email` | Irreversible outbound TLS SMTP (`AUTH XOAUTH2` / `AUTH PLAIN`); marked `destructiveHint: true`. |
