---
name: review-loop
description: >-
  Use this skill when the user asks to run an iterative multi-reviewer adversarial
  review-and-fix loop on a focused part of folio-mcp until no significant findings
  remain. Launches parallel read-only reviewers and a verifying fixer in rounds via
  `run_workflow` until convergence.
---

# Convergent Multi-Reviewer Audit & Fix Loop

Runs a bounded, iterative **Review → Triage & Fix → Verify** workflow on a focused slice of `folio-mcp` using `run_workflow` until zero significant findings remain.

## How It Works

Each round:
1. **Parallel Fresh Reviewers (`research` agents):** Fans out specialized read-only reviewers (default: *Security, Token-Blindness & Prompt-Injection Hygiene*, *Protocol Correctness & Read/Write Safety*, *Cross-Platform Compatibility, Discovery & Keyring*, and *Resource Bounds, Error Handling & Edge Cases*). Each reviewer returns strict JSON findings with `severity`, `file`, `lines`, `evidence`, `failure_scenario`, and `suggested_fix`.
2. **Severity Filter:** Keeps only findings meeting `min_severity` (default: `high`, i.e. `critical` + `high`). If none remain, the loop **converges and exits cleanly**.
3. **Triage, Fix & Verify (`self` agent):** A single writer agent deduplicates overlapping findings, verifies each claim against the actual code, rejects false positives with concrete reasons, fixes every confirmed bug, adds targeted regression tests, and runs the repo's verification gates (`./scripts/check-file-sizes.sh`, `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --lib`, `cargo test`).
4. **Anti-Oscillation & Stopping Rules:**
   - Verified false positives are passed to subsequent rounds so reviewers do not repeatedly report intentional invariants (unless they provide new contradicting evidence).
   - Summaries of fixes applied in prior rounds are passed forward so the next round explicitly audits newly introduced code for regressions.
   - Stops immediately when:
     - 0 significant findings remain (`CONVERGED`),
     - all remaining findings were verified false positives (`CONVERGED_AFTER_TRIAGE`),
     - a fix round fails verification gates (`STOPPED_GATES_FAILED`), or
     - `max_rounds` is reached (`MAX_ROUNDS_REACHED`).

## Invocation

First read the `run-workflow` skill if you have not already, then invoke `run_workflow` with:

- `ScriptPath`: `/var/home/brad/source/repos/folio-mcp/.agents/skills/review-loop/scripts/review_loop.py`
- `Cwd`: `/var/home/brad/source/repos/folio-mcp`
- `Description`: Short summary including the target scope (e.g., `"Convergent review loop on opt-in write tools"`)
- `Args`:
  - `scope` (**required**, `string` or `list[string]`): Focused files, directories, or subsystem to audit. Keep scopes targeted (typically 2–18 files or one cohesive subsystem) for highest signal.
  - `focus` (optional, `string`): Extra symptoms, invariants, or edge cases to emphasize.
  - `angles` (optional, `list[string]`): Custom review angles (omit to use the 4 defaults, or narrow to 2–3 when auditing a focused single-layer module).
  - `min_severity` (optional, `"critical" | "high" | "medium"`, default `"high"`): Lowest severity that triggers another fix round.
  - `max_rounds` (optional, `int`, default `4`, range `1..8`): Hard cap on rounds.
  - `gates` (optional, `list[string]`): Custom verification commands to run after each fix round (defaults to the `folio-mcp` gates in `AGENTS.md`).
  - `dry_run` (optional, `bool`, default `false`): Run 1 review round only and print findings without editing files.
  - `reviewer_timeout_secs` (optional, `int`, default `300`, range `30..1800`): Per-reviewer timeout.
  - `fixer_timeout_secs` (optional, `int`, default `900`, range `60..3600`): Fixer phase timeout.
  - `reviewer_retries` (optional, `int`, default `1`, range `0..2`): Retries per reviewer on timeout/error.
  - `reviewer_model` (optional, `"inherit" | "flash_lite" | "flash" | "pro"`, default `"inherit"`): Reviewer model override.

## After the Workflow Finishes

1. Inspect the workflow `Logs` and `Output` JSON summary (rounds run, convergence status, every fix applied, regression tests added, and any deferred/rejected items).
2. Review `git diff --stat` and run the full repo verification gates if any follow-up edits were made (and update `CHANGELOG.md` / `ROADMAP.md` if notable).
3. Present a concise summary to the user with clickable `file://` links.
