# AGENTS.md — folio-mcp

Guidance for AI agents and contributors working in this repository.

## Project Overview

**folio-mcp** is a pure-Rust, token-blind, read-only-by-default MCP server for system Mail, Calendar, Contacts, and Tasks. It combines OS-native account discovery (starting with GNOME Online Accounts over D-Bus on Linux, with clean traits ready for macOS EventKit/Contacts and Windows adapters) and standard open protocols (IMAP, CalDAV, CardDAV, OS keyring).

## Engineering Invariants

1. **Token-blind & read-only by default:**
   - Never print, log, serialize, or return OAuth access tokens, refresh tokens, or passwords in MCP tool outputs, stdout, or tracing logs. Always wrap credentials in `SecretString` with redacted `Debug`.
   - Never mutate remote mail/calendar/contact/task state unless the caller explicitly enables the corresponding opt-in write scope. Default read-only IMAP connections MUST open mailboxes using `EXAMINE` and `BODY.PEEK[...]`, never `SELECT` + flag mutations or `EXPUNGE`.
   - Keep `stdout` strictly reserved for MCP JSON-RPC 2.0 frames; all diagnostic logging MUST go to `stderr`.
2. **Strict Rust build hygiene:**
   - Rust Edition 2024, `unsafe_code = "deny"` workspace-wide with `#![cfg_attr(not(any(target_os = "macos", target_os = "windows")), forbid(unsafe_code))]` (allowing `unsafe` strictly inside macOS `objc2` Apple framework FFI adapters under `src/macos/{eventkit,eventkit_extract,contacts}.rs` and the Windows COM `IDispatch` FFI adapter under `src/windows/dispatch.rs` with explicit `// SAFETY:` invariants).
   - Enforce `clippy::all`, `clippy::pedantic`, and `clippy::cognitive_complexity` (`-D warnings`, with thresholds in `clippy.toml`).
   - Use typed `thiserror` errors (`FolioError`) in library code and `anyhow` only in `main.rs`. Avoid `unwrap()` / `expect()` in production paths.
   - Keep every source file under 500 lines (`./scripts/check-file-sizes.sh`) by decomposing cleanly by responsibility.
3. **Pure Rust, zero OpenSSL, zero Node:**
   - Use `rustls` + `webpki-roots` for all TLS (IMAP, SMTP, and HTTPS/WebDAV).
   - Use `zbus` (pure Rust D-Bus) on Linux so no C `libgoa` / `glib` build deps are required.
4. **Deterministic, flake-free tests:**
   - Test parsers (`mime`, `ics`, `vcard`, `webdav`), sanitization, config parsing, protocol clients (loopback TLS mock IMAP/SMTP and `wiremock` CalDAV/CardDAV/Tasks), and MCP JSON-RPC framing offline—never rely on live network calls or live user accounts in `cargo test`.
5. **Keep docs in sync:**
   - Update `CHANGELOG.md` under `## [Unreleased]` (or the version heading when cutting a release) and keep `ROADMAP.md` strictly forward-looking.

## Convergent Adversarial Review (`review-loop`)

Before committing or pushing any non-trivial new feature, protocol/auth/write change, installer script, or security/sanitization change:

1. **Run the repository's `review-loop` skill** (`.agents/skills/review-loop/SKILL.md` via `run_workflow` using `.agents/skills/review-loop/scripts/review_loop.py` with `Cwd` set to `/var/home/brad/source/repos/folio-mcp`) scoped to the newly added or modified files (typically 2–18 files, `min_severity="high"`, `max_rounds=4`), using angles tailored to the touched surface:
   - **Security, Token-Blindness & Prompt-Injection Hygiene**
   - **Protocol Correctness & Read/Write Safety (IMAP, SMTP, CalDAV, CardDAV, Tasks)**
   - **Cross-Platform Compatibility, Discovery & Keyring**
   - **Resource Bounds, Error Handling & Edge Cases**
2. **Fix every verified `critical`/`high` finding** and add targeted regression tests before committing.
3. **Skip `review-loop` only for trivial changes** (docs-only edits, roadmap/changelog tweaks, single-line typo/copy fixes, or pure workflow/skill scaffolding).

## Branch, Pull Request & SemVer Tagging Workflow

All changes MUST land on `main` via short-lived, semantically named Pull Requests—never commit or push directly to `main`:

1. **Always create a semantically named branch off up-to-date `main`:** Use conventional prefixes (`feat/<slug>`, `fix/<slug>`, `refactor/<slug>`, `chore/<slug>`, `docs/<slug>`).
2. **Run `review-loop` & all verification gates on the branch** before opening or updating the PR.
3. **Bump `version` in `Cargo.toml` according to SemVer** (`0.X.Y` minor for new features, patch for fixes) and update `CHANGELOG.md` when preparing a tagged release PR.
4. **Open a Pull Request against `main`** (`gh pr create`), wait for all 3-OS CI checks (`Rust (ubuntu-latest)`, `Rust (macos-latest)`, `Rust (windows-latest)`) to pass, then **squash-merge** (`gh pr merge --squash`). GitHub automatically deletes the merged remote branch.
5. Immediately switch back to `main`, `git pull --ff-only`, `git fetch --prune`, delete the local branch (`git branch -D <branch>`), and cut the matching annotated SemVer tag (`git tag -a vX.Y.Z -m "vX.Y.Z" && git push origin vX.Y.Z`) on `main` when shipping a release.

## Verification Commands

Run before committing or pushing any change:

```bash
./scripts/check-file-sizes.sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --lib
cargo test
```
