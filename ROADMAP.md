# folio-mcp Roadmap

This is a forward-looking roadmap in **Now / Next / Later** order. Completed work moves to [`CHANGELOG.md`](CHANGELOG.md).

## Now

- **Linux Evolution Data Server (EDS) Local Cache Adapter** — Optional instant offline Calendar & Contacts queries via `evolution-calendar-factory` / `evolution-addressbook-factory` over D-Bus alongside direct CalDAV/CardDAV.

## Next

- **macOS Native Backends (`EventKit` + `Contacts.framework` + Mail.app)** — Native zero-config Calendar, Reminders, and Contacts discovery on macOS via `objc2-event-kit` / `objc2-contacts`, plus optional read-only Mail.app `Envelope Index` + `.emlx` reader.
- **Streamable HTTP MCP Transport (`127.0.0.1`)** — Optional localhost Streamable HTTP mode for sharing one host's system accounts with trusted tailnet MCP clients (such as Redstart).

## Later

- **Windows Classic Outlook COM Backend** — Optional local COM adapter on Windows alongside universal IMAP/CalDAV/CardDAV + Windows Credential Manager.
- **KDE Akonadi / KAccounts Discovery** — Native Linux KDE Plasma account auto-discovery alongside GNOME Online Accounts.
