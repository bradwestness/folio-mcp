# Contributing to folio-mcp

Thank you for your interest in contributing to **folio-mcp**!

## Prerequisites

- [Rust](https://rustup.rs/) stable toolchain (Edition 2024) with `rustfmt` and `clippy`

## Repository Principles

Please keep these core invariants in mind (see [AGENTS.md](AGENTS.md) for full details):

1. **Token-blind & read-only by default:** Never log, print, or serialize OAuth tokens or passwords (`SecretString` only). Keep `stdout` strictly reserved for MCP JSON-RPC 2.0 frames. Default IMAP access must remain read-only (`EXAMINE`, `BODY.PEEK[...]`), with all mutations gated behind explicit opt-in write scopes.
2. **Pure Rust, zero OpenSSL, zero Node:** Use `rustls` + `webpki-roots` for TLS and `zbus` on Linux.
3. **Strict build & size hygiene:** `unsafe_code = "forbid"`, `clippy::all` + `clippy::pedantic` + `clippy::cognitive_complexity` (`-D warnings`), `thiserror` in library code, and every file under `src/` at or below 500 lines (`./scripts/check-file-sizes.sh`).
4. **Offline, deterministic tests:** All tests run against local mocks/fixtures with zero live network or live account dependencies.

## Local Verification

Before opening a pull request, run the full verification suite:

```bash
./scripts/check-file-sizes.sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --lib
cargo test
```

## Pull Request Workflow

1. Create a short-lived, semantically named branch from `main` (`feat/<slug>`, `fix/<slug>`, `refactor/<slug>`, `chore/<slug>`, or `docs/<slug>`).
2. Keep changes focused, well-tested, and compliant with all verification gates.
3. Update [CHANGELOG.md](CHANGELOG.md) under `## [Unreleased]` for notable user-facing changes (and [ROADMAP.md](ROADMAP.md) when completing planned items).
4. Open a pull request against `main` describing the motivation, changes, and verification results. All PRs are squash-merged once required 3-OS CI checks pass.
