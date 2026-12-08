# Security Policy

## Supported Versions

Security fixes are provided for the latest release line of **folio-mcp**.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Because `folio-mcp` handles OS keyring credentials, email/calendar/contact/task protocols (IMAP, SMTP, CalDAV, CardDAV), untrusted message content (prompt-injection sanitization), and opt-in write scopes, please report suspected vulnerabilities privately using **[GitHub Security Advisories](https://github.com/bradwestness/folio-mcp/security/advisories/new)**.

When reporting, please include:
- Affected version or commit SHA and OS platform (Linux, macOS, or Windows)
- A concise reproduction or proof of concept
- Impact assessment (e.g., credential/token leak, read-only/write-gate bypass, protocol/header/shell injection, installer verification bypass)

We will acknowledge receipt promptly and coordinate a fix and disclosure timeline with you.
