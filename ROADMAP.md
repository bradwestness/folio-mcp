# folio-mcp Roadmap

This is a forward-looking roadmap in **Now / Next / Later** order. Completed work moves to [`CHANGELOG.md`](CHANGELOG.md).

## Now

- **Recurring iCalendar Event Expansion (`RRULE`)** — Expand recurring `VEVENT` rules (`DAILY`, `WEEKLY`, `MONTHLY`, `EXDATE`, `RECURRENCE-ID`) within requested date windows so recurring meetings always appear accurately in `list_events`.
- **Linux Evolution Data Server (EDS) Local Cache Adapter** — Optional instant offline Calendar & Contacts queries via `evolution-calendar-factory` / `evolution-addressbook-factory` over D-Bus alongside direct CalDAV/CardDAV.

## Next

- **macOS Native Backends (`EventKit` + `Contacts.framework` + Mail.app)** — Native zero-config Calendar, Reminders, and Contacts discovery on macOS via `objc2-event-kit` / `objc2-contacts`, plus optional read-only Mail.app `Envelope Index` + `.emlx` reader.
- **Opt-In Draft Creation (`create_draft`)** — Explicit `--allow-drafts` / config flag to save IMAP drafts without ever enabling direct send or delete.
- **Streamable HTTP MCP Transport (`127.0.0.1`)** — Optional localhost Streamable HTTP mode for sharing one host's system accounts with trusted tailnet MCP clients (such as Redstart).

## Later

- **Windows Classic Outlook COM Backend** — Optional local COM adapter on Windows alongside universal IMAP/CalDAV/CardDAV + Windows Credential Manager.
- **KDE Akonadi / KAccounts Discovery** — Native Linux KDE Plasma account auto-discovery alongside GNOME Online Accounts.
