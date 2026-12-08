## Summary

<!-- Concise summary of what changed and why. -->

## Verification

- [ ] `./scripts/check-file-sizes.sh`, `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --lib`, and `cargo test` pass
- [ ] Added or updated targeted offline tests covering the change
- [ ] Updated `CHANGELOG.md` (and `ROADMAP.md` / `docs/` if applicable)
