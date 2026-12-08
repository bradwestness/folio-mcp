//! Regression tests for installer scripts (`scripts/install.sh`, `scripts/install.ps1`)
//! and the GitHub release workflow (`.github/workflows/release.yml`).

use std::fs;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn install_sh_avoids_bash4_syntax_and_local_exit_traps() {
    let script = fs::read_to_string(repo_root().join("scripts/install.sh"))
        .expect("read scripts/install.sh")
        .replace("\r\n", "\n");

    assert!(
        !script.contains(",,}") && !script.contains("^^}"),
        "scripts/install.sh must remain compatible with stock macOS /bin/bash 3.2 (no Bash 4 case-modification expansions)"
    );
    assert!(
        !script.contains("mapfile ") && !script.contains("readarray "),
        "scripts/install.sh must not use Bash 4-only mapfile/readarray"
    );
    assert!(
        !script.contains("declare -A"),
        "scripts/install.sh must not use Bash 4-only associative arrays"
    );
    assert!(
        !script.contains("trap 'rm -rf \"$tmp_"),
        "scripts/install.sh must not register EXIT traps referencing function-local temp variables"
    );
    assert!(
        script.contains("trap cleanup EXIT"),
        "scripts/install.sh must register a top-level cleanup EXIT trap"
    );
    assert!(
        script.contains("if [[ $# -gt 0 ]]; then\n    parse_args \"$@\"\n  else"),
        "scripts/install.sh must guard `parse_args \"$@\"` with `$# -gt 0` for macOS Bash 3.2 `set -u` compatibility"
    );
    assert!(
        script.contains("if [[ $# -gt 0 ]]; then\n    main \"$@\"\n  else"),
        "scripts/install.sh must guard `main \"$@\"` with `$# -gt 0` for macOS Bash 3.2 `set -u` compatibility"
    );

    // Every top-level UPPER_CASE variable declared in scripts/install.sh must be read
    // somewhere in the script (prevents ShellCheck SC2034 failures in Linux/macOS CI).
    for line in script.lines() {
        let Some((lhs, _rhs)) = line.split_once('=') else {
            continue;
        };
        if !lhs.is_empty()
            && lhs
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            && lhs.as_bytes()[0].is_ascii_uppercase()
        {
            let plain_ref = format!("${lhs}");
            let braced_ref = format!("${{{lhs}");
            assert!(
                script.contains(&plain_ref) || script.contains(&braced_ref),
                "top-level variable `{lhs}` in scripts/install.sh is never read (would fail ShellCheck SC2034)"
            );
        }
    }
}

#[test]
fn install_ps1_is_powershell_5_1_compatible() {
    let raw = fs::read(repo_root().join("scripts/install.ps1")).expect("read scripts/install.ps1");
    assert!(
        !raw.starts_with(&[0xEF, 0xBB, 0xBF]),
        "scripts/install.ps1 must not start with a UTF-8 BOM (breaks `irm ... | iex` in PowerShell 5.1 and 7)"
    );
    assert!(
        raw.is_ascii(),
        "scripts/install.ps1 must be pure ASCII so it decodes identically under UTF-8 and Windows-1252 in PowerShell 5.1 and 7"
    );
    let script = String::from_utf8(raw).expect("ASCII script is valid UTF-8");

    assert!(
        !script.contains(".Split(';', [System.StringSplitOptions]::RemoveEmptyEntries)"),
        "scripts/install.ps1 must not call String.Split(string, StringSplitOptions), which fails on Windows PowerShell 5.1"
    );
    assert!(
        !script.contains("[Net.SecurityProtocolType]::Tls13"),
        "scripts/install.ps1 must not unconditionally reference SecurityProtocolType::Tls13 (breaks PowerShell 5.1 / Windows 10)"
    );
    assert!(
        script.contains("$PSVersionTable.PSVersion.Major -lt 6"),
        "scripts/install.ps1 should scope ServicePointManager TLS configuration to Windows PowerShell (< 6)"
    );
    assert!(
        script.contains(".Replace('/', '\\')"),
        "scripts/install.ps1 must normalize internal '/' separators to '\\' when comparing Windows PATH entries"
    );
    assert!(
        !script.contains("$TargetVersion"),
        "scripts/install.ps1 must not keep dead $TargetVersion assignments"
    );
    assert!(
        script.contains("if ($installedOk -and $null -ne $backup"),
        "Install-BinaryAtomic must only delete $backup in finally after replacement succeeded"
    );
    assert!(
        script.contains("function Invoke-CargoInstall")
            && script.contains("function Get-VerifiedVersionOutput")
            && script.contains("function Invoke-DoctorBestEffort"),
        "scripts/install.ps1 must wrap native cargo/--version/doctor invocations in PowerShell 5.1-safe helpers"
    );
}

#[test]
fn release_workflow_validates_and_checks_out_exact_tag() {
    let workflow = fs::read_to_string(repo_root().join(".github/workflows/release.yml"))
        .expect("read .github/workflows/release.yml");

    assert!(
        workflow.contains("ref: refs/tags/${{ steps.tag.outputs.tag }}"),
        "release.yml validate job must verify the requested tag exists before building"
    );
    let checkout_ref_count = workflow
        .matches("ref: refs/tags/${{ needs.validate.outputs.tag }}")
        .count();
    assert!(
        checkout_ref_count >= 2,
        "release.yml build and publish jobs must both check out refs/tags/<validated tag> (found {checkout_ref_count})"
    );
    assert!(
        workflow.contains("--verify-tag"),
        "release.yml must pass --verify-tag to `gh release create` to prevent fabricating tags"
    );
}

const ALLOWED_TOP_LEVEL_WORKFLOW_KEYS: &[&str] = &[
    "name",
    "run-name",
    "on",
    "permissions",
    "env",
    "defaults",
    "concurrency",
    "jobs",
];

fn strip_yaml_inline_comment(text: &str) -> &str {
    let bytes = text.as_bytes();
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'#' && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) {
            return text[..idx].trim_end();
        }
    }
    text.trim_end()
}

fn is_yaml_mapping_key(trimmed: &str) -> bool {
    let Some((key, rest)) = trimmed.split_once(':') else {
        return false;
    };
    !key.is_empty()
        && (key.as_bytes()[0].is_ascii_alphabetic() || key.as_bytes()[0] == b'_')
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && (rest.is_empty() || rest.as_bytes()[0].is_ascii_whitespace())
}

fn is_valid_yaml_structural_line(trimmed: &str) -> bool {
    trimmed.starts_with('#')
        || trimmed == "-"
        || trimmed.starts_with("- ")
        || is_yaml_mapping_key(trimmed)
}

fn is_yaml_block_scalar_header(value: &str) -> bool {
    let indicator = strip_yaml_inline_comment(value).trim();
    let Some(rest) = indicator
        .strip_prefix('|')
        .or_else(|| indicator.strip_prefix('>'))
    else {
        return false;
    };
    rest.bytes().all(|b| matches!(b, b'-' | b'+' | b'1'..=b'9'))
}

fn parse_run_step_line(indent: usize, trimmed: &str) -> Option<(usize, &str)> {
    if let Some(rest) = trimmed.strip_prefix("run:") {
        if rest.is_empty() || rest.as_bytes()[0].is_ascii_whitespace() {
            return Some((indent, rest.trim()));
        }
    } else if let Some(after_dash) = trimmed.strip_prefix("- ") {
        let after_ws = after_dash.trim_start();
        if let Some(rest) = after_ws.strip_prefix("run:")
            && (rest.is_empty() || rest.as_bytes()[0].is_ascii_whitespace())
        {
            let key_indent = indent + 2 + (after_dash.len() - after_ws.len());
            return Some((key_indent, rest.trim()));
        }
    }
    None
}

struct ActiveRunBlock {
    key_indent: usize,
    content_indent: Option<usize>,
    start_line: usize,
}

fn validate_top_level_key(line_num: usize, trimmed: &str) -> Result<(), String> {
    let Some((key, rest)) = trimmed.split_once(':') else {
        return Err(format!(
            "line {line_num}: unexpected unindented top-level content `{trimmed}`"
        ));
    };
    if !(rest.is_empty() || rest.as_bytes()[0].is_ascii_whitespace())
        || !ALLOWED_TOP_LEVEL_WORKFLOW_KEYS.contains(&key)
    {
        return Err(format!(
            "line {line_num}: invalid top-level workflow key `{trimmed}`"
        ));
    }
    Ok(())
}

fn validate_workflow_run_blocks_and_structure(workflow: &str) -> Result<(), String> {
    let mut active_run: Option<ActiveRunBlock> = None;

    for (idx, line) in workflow.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();

        if trimmed.is_empty() {
            continue;
        }

        if let Some(block) = active_run.as_mut() {
            match block.content_indent {
                None => {
                    if indent <= block.key_indent {
                        return Err(format!(
                            "line {}: empty or unindented `run:` block scalar before line {line_num}: `{trimmed}`",
                            block.start_line
                        ));
                    }
                    block.content_indent = Some(indent);
                    if line.contains("${{") {
                        return Err(format!(
                            "line {line_num}: GitHub Actions expression interpolation is forbidden inside `run:` blocks: `{trimmed}`"
                        ));
                    }
                    continue;
                }
                Some(content_indent) => {
                    if indent >= content_indent {
                        if line.contains("${{") {
                            return Err(format!(
                                "line {line_num}: GitHub Actions expression interpolation is forbidden inside `run:` blocks: `{trimmed}`"
                            ));
                        }
                        continue;
                    }
                    if indent > block.key_indent {
                        return Err(format!(
                            "line {line_num}: line dedented below `run:` block scalar indent ({indent} < {content_indent}) breaks YAML: `{trimmed}`"
                        ));
                    }
                    if !is_valid_yaml_structural_line(trimmed) {
                        return Err(format!(
                            "line {line_num}: unindented non-YAML token terminates `run:` block scalar and breaks YAML: `{trimmed}`"
                        ));
                    }
                    active_run = None;
                }
            }
        }

        if indent == 0 && !trimmed.starts_with('#') {
            validate_top_level_key(line_num, trimmed)?;
        }

        if let Some((key_indent, value)) = parse_run_step_line(indent, trimmed) {
            if is_yaml_block_scalar_header(value) {
                active_run = Some(ActiveRunBlock {
                    key_indent,
                    content_indent: None,
                    start_line: line_num,
                });
            } else if value.contains("${{") {
                return Err(format!(
                    "line {line_num}: GitHub Actions expression interpolation is forbidden in inline `run:` command: `{trimmed}`"
                ));
            }
        }
    }

    if let Some(block) = active_run
        && block.content_indent.is_none()
    {
        return Err(format!(
            "line {}: `run:` block scalar has no body lines",
            block.start_line
        ));
    }

    Ok(())
}

struct TopLevelSection<'a> {
    inline_value: Option<&'a str>,
    body: Vec<(usize, &'a str)>,
}

fn extract_top_level_section<'a>(
    workflow: &'a str,
    target_key: &str,
) -> Result<TopLevelSection<'a>, String> {
    let mut found = false;
    let mut in_section = false;
    let mut inline_value: Option<&'a str> = None;
    let mut body = Vec::new();

    for line in workflow.lines() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if indent == 0 {
            if let Some((key, rest)) = trimmed.split_once(':')
                && key == target_key
                && (rest.is_empty() || rest.as_bytes()[0].is_ascii_whitespace())
            {
                if found {
                    return Err(format!("duplicate top-level `{target_key}:` section"));
                }
                found = true;
                in_section = true;
                let value = strip_yaml_inline_comment(rest).trim();
                inline_value = (!value.is_empty()).then_some(value);
                continue;
            }
            in_section = false;
            continue;
        }
        if in_section {
            body.push((indent, strip_yaml_inline_comment(trimmed)));
        }
    }

    if !found {
        return Err(format!("missing top-level `{target_key}:` section"));
    }
    Ok(TopLevelSection { inline_value, body })
}

fn validate_workflow_triggers(workflow: &str) -> Result<(), String> {
    let section = extract_top_level_section(workflow, "on")?;
    if let Some(inline_val) = section.inline_value {
        if inline_val == "workflow_dispatch" && section.body.is_empty() {
            return Ok(());
        }
        return Err(format!(
            "`on:` must declare only `workflow_dispatch`, found inline `{inline_val}`"
        ));
    }

    let Some(trigger_indent) = section.body.iter().map(|(indent, _)| *indent).min() else {
        return Err("`on:` section must declare `workflow_dispatch:`".to_string());
    };
    let direct_triggers: Vec<&str> = section
        .body
        .iter()
        .filter(|(indent, _)| *indent == trigger_indent)
        .map(|(_, line)| *line)
        .collect();
    if direct_triggers.is_empty() {
        return Err("`on:` section has no triggers".to_string());
    }
    for trigger in direct_triggers {
        let Some((key, rest)) = trigger.split_once(':') else {
            return Err(format!("unexpected trigger entry under `on:`: `{trigger}`"));
        };
        if key != "workflow_dispatch"
            || !(rest.is_empty() || rest.as_bytes()[0].is_ascii_whitespace())
        {
            return Err(format!(
                "workflow must be dispatch-only (only `workflow_dispatch:` allowed under `on:`), found `{trigger}`"
            ));
        }
    }
    Ok(())
}

fn validate_workflow_permissions(workflow: &str) -> Result<(), String> {
    let section = extract_top_level_section(workflow, "permissions")?;
    if let Some(inline_val) = section.inline_value {
        return Err(format!(
            "top-level `permissions:` must be an explicit mapping with `contents: read`, found `{inline_val}`"
        ));
    }
    if section.body.len() != 1 || section.body[0].1.trim() != "contents: read" {
        return Err(format!(
            "top-level `permissions:` must grant only `contents: read`, found {:?}",
            section
                .body
                .iter()
                .map(|(_, line)| *line)
                .collect::<Vec<_>>()
        ));
    }

    // Reject any job-level `permissions:` block granting write access (outside `run:` bodies).
    let mut run_key_indent: Option<usize> = None;
    let mut run_content_indent: Option<usize> = None;
    let mut perm_block_indent: Option<usize> = None;

    for (idx, line) in workflow.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(key_indent) = run_key_indent {
            let content_indent = *run_content_indent.get_or_insert(indent);
            if indent >= content_indent {
                continue;
            }
            if indent <= key_indent {
                run_key_indent = None;
                run_content_indent = None;
            }
        }
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some((key_indent, value)) = parse_run_step_line(indent, trimmed) {
            if is_yaml_block_scalar_header(value) {
                run_key_indent = Some(key_indent);
                run_content_indent = None;
            }
            perm_block_indent = None;
            continue;
        }

        let cleaned = strip_yaml_inline_comment(trimmed);
        if let Some(p_indent) = perm_block_indent {
            if indent <= p_indent {
                perm_block_indent = None;
            } else {
                let value = cleaned.split_once(':').map_or(cleaned, |(_, v)| v.trim());
                if value == "write" || value == "write-all" {
                    return Err(format!(
                        "line {line_num}: workflow `permissions:` must not grant write access: `{cleaned}`"
                    ));
                }
                continue;
            }
        }
        if let Some(rest) = cleaned.strip_prefix("permissions:")
            && (rest.is_empty() || rest.as_bytes()[0].is_ascii_whitespace())
        {
            let value = rest.trim();
            if value.contains("write") {
                return Err(format!(
                    "line {line_num}: workflow `permissions:` must not grant write access: `{cleaned}`"
                ));
            }
            perm_block_indent = Some(indent);
        }
    }

    Ok(())
}

fn validate_dispatch_only_workflow(workflow: &str) -> Result<(), String> {
    let normalized = workflow.replace("\r\n", "\n");
    validate_workflow_run_blocks_and_structure(&normalized)?;
    validate_workflow_triggers(&normalized)?;
    validate_workflow_permissions(&normalized)?;
    Ok(())
}

#[test]
fn test_install_scripts_workflow_is_dispatch_only_and_injection_safe() {
    let workflow =
        fs::read_to_string(repo_root().join(".github/workflows/test-install-scripts.yml"))
            .expect("read .github/workflows/test-install-scripts.yml")
            .replace("\r\n", "\n");

    if let Err(err) = validate_dispatch_only_workflow(&workflow) {
        panic!("test-install-scripts.yml failed workflow security/YAML validation: {err}");
    }
    assert!(
        workflow.contains("actions/checkout@v7"),
        "test-install-scripts.yml should use Node 24-native actions/checkout@v7"
    );
    assert!(
        workflow.contains("Already up to date:")
            && workflow.contains("--force")
            && workflow.contains("-Force"),
        "test-install-scripts.yml should cover already-up-to-date and --force/-Force paths"
    );
    assert!(
        workflow.contains("$installParams = @{")
            && workflow.contains(r"& .\scripts\install.ps1 @installParams")
            && !workflow.contains(r"& .\scripts\install.ps1 @argsList"),
        "test-install-scripts.yml must use hashtable splatting (not array splatting) when passing named/switch parameters to scripts\\install.ps1"
    );
}

const SAMPLE_DISPATCH_WORKFLOW: &str = "\
name: Sample
on:
  workflow_dispatch:
    inputs:
      release_version:
        type: string
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-24.04
    steps:
      - name: Safe step
        env:
          RELEASE_VERSION: ${{ inputs.release_version }}
        run: |
          $check = @'
            Write-Host 'ok'
          '@
          Write-Host $env:RELEASE_VERSION
";

#[test]
fn workflow_validator_rejects_broken_yaml_and_injection() {
    assert!(
        validate_dispatch_only_workflow(SAMPLE_DISPATCH_WORKFLOW).is_ok(),
        "valid dispatch-only workflow with properly indented PowerShell here-string should pass"
    );

    // 1. Column-0 `'@` (WF-001) and partially dedented `'@` break YAML block scalars.
    for (label, replacement) in [
        ("column-0 `'@`", "'@"),
        ("partially dedented `'@`", "         '@"),
        ("`'@` at `run:` indent", "        '@"),
    ] {
        let broken = SAMPLE_DISPATCH_WORKFLOW.replace("          '@", replacement);
        assert!(
            validate_dispatch_only_workflow(&broken).is_err(),
            "{label} inside `run: |` must be rejected"
        );
    }

    // 2. Lines AFTER an indented `'@` must still be scanned for expression injection.
    let post_herestring_injection = SAMPLE_DISPATCH_WORKFLOW.replace(
        "Write-Host $env:RELEASE_VERSION",
        "Write-Host ${{ inputs.release_version }}",
    );
    assert!(
        validate_dispatch_only_workflow(&post_herestring_injection).is_err(),
        "expression interpolation after here-string terminator inside `run: |` must be rejected"
    );

    // 3. Expression injection variants inside `run:` and `- run:` blocks (including comments).
    for expr in [
        "${{ inputs.release_version }}",
        "${{inputs.release_version}}",
        "${{  inputs.release_version  }}",
        "${{ github.event.inputs.release_version }}",
        "${{ secrets.GITHUB_TOKEN }}",
        "# ${{ inputs.release_version }}",
    ] {
        let injected = SAMPLE_DISPATCH_WORKFLOW.replace("Write-Host $env:RELEASE_VERSION", expr);
        assert!(
            validate_dispatch_only_workflow(&injected).is_err(),
            "expression `{expr}` inside `run: |` must be rejected"
        );
        let dash_run_inline = format!("{SAMPLE_DISPATCH_WORKFLOW}      - run: echo {expr}\n");
        assert!(
            validate_dispatch_only_workflow(&dash_run_inline).is_err(),
            "expression `{expr}` in inline `- run:` must be rejected"
        );
        let dash_run_block =
            format!("{SAMPLE_DISPATCH_WORKFLOW}      - run: |\n          echo {expr}\n");
        assert!(
            validate_dispatch_only_workflow(&dash_run_block).is_err(),
            "expression `{expr}` in `- run: |` block must be rejected"
        );
    }
}

#[test]
fn workflow_validator_rejects_escalated_permissions_and_extra_triggers() {
    // 1. Missing or escalated permissions.
    let missing_perms = SAMPLE_DISPATCH_WORKFLOW.replace("permissions:\n  contents: read\n", "");
    assert!(
        validate_dispatch_only_workflow(&missing_perms).is_err(),
        "missing top-level `permissions:` block must be rejected"
    );
    let write_perms = SAMPLE_DISPATCH_WORKFLOW.replace("contents: read", "contents: write");
    assert!(
        validate_dispatch_only_workflow(&write_perms).is_err(),
        "`contents: write` must be rejected"
    );
    let write_all = SAMPLE_DISPATCH_WORKFLOW
        .replace("permissions:\n  contents: read", "permissions: write-all");
    assert!(
        validate_dispatch_only_workflow(&write_all).is_err(),
        "`permissions: write-all` must be rejected"
    );
    let job_write_perms = SAMPLE_DISPATCH_WORKFLOW.replace(
        "    runs-on: ubuntu-24.04",
        "    permissions:\n      contents: write\n    runs-on: ubuntu-24.04",
    );
    assert!(
        validate_dispatch_only_workflow(&job_write_perms).is_err(),
        "job-level write permissions must be rejected"
    );

    // 2. Extra or inline non-dispatch triggers.
    for extra in [
        "  push:\n",
        "  pull_request:\n",
        "  pull_request_target:\n",
        "  schedule:\n    - cron: '0 0 * * *'\n",
        "  workflow_call:\n",
        "  workflow_run:\n",
    ] {
        let with_extra = SAMPLE_DISPATCH_WORKFLOW.replace("on:\n", &format!("on:\n{extra}"));
        assert!(
            validate_dispatch_only_workflow(&with_extra).is_err(),
            "extra trigger `{extra}` must be rejected"
        );
    }
    let inline_array_trigger = SAMPLE_DISPATCH_WORKFLOW.replace(
        "on:\n  workflow_dispatch:\n    inputs:\n      release_version:\n        type: string",
        "on: [workflow_dispatch, push]",
    );
    assert!(
        validate_dispatch_only_workflow(&inline_array_trigger).is_err(),
        "inline array `on: [workflow_dispatch, push]` must be rejected"
    );
}

#[cfg(unix)]
mod unix_install_sh_tests {
    use std::fmt::Write as _;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use tempfile::TempDir;

    use super::repo_root;

    fn run_bash(script_body: &str, env_vars: &[(&str, &Path)]) -> std::process::Output {
        let mut cmd = Command::new("/bin/bash");
        cmd.arg("-c").arg(script_body);
        for (key, val) in env_vars {
            cmd.env(key, val);
        }
        cmd.output().expect("run /bin/bash")
    }

    #[test]
    fn install_sh_exit_trap_cleans_up_temp_dir_and_staged_bin_with_exit_zero() {
        let install_sh = repo_root().join("scripts/install.sh");
        let work = TempDir::new().expect("create work tempdir");
        let marker = work.path().join("paths.txt");

        let body = r#"
            set -euo pipefail
            source "$INSTALL_SH"
            simulate_install() {
              TMP_DIR="$(make_temp_dir)"
              touch "$TMP_DIR/payload"
              STAGED_BIN="$WORK_DIR/.folio-mcp.tmp.test"
              touch "$STAGED_BIN"
              printf '%s\n%s\n' "$TMP_DIR" "$STAGED_BIN" > "$MARKER_FILE"
            }
            simulate_install
        "#;

        let out = run_bash(
            body,
            &[
                ("INSTALL_SH", &install_sh),
                ("WORK_DIR", work.path()),
                ("MARKER_FILE", &marker),
            ],
        );
        assert!(
            out.status.success(),
            "expected exit 0 after function return + EXIT trap, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let paths = fs::read_to_string(&marker).expect("read recorded paths");
        let mut lines = paths.lines();
        let tmp_dir = lines.next().expect("recorded TMP_DIR");
        let staged_bin = lines.next().expect("recorded STAGED_BIN");
        assert!(
            !Path::new(tmp_dir).exists(),
            "EXIT trap should remove TMP_DIR ({tmp_dir})"
        );
        assert!(
            !Path::new(staged_bin).exists(),
            "EXIT trap should remove leftover STAGED_BIN ({staged_bin})"
        );
    }

    #[test]
    fn install_sh_verify_checksum_handles_uppercase_crlf_and_fails_closed() {
        let install_sh = repo_root().join("scripts/install.sh");
        let work = TempDir::new().expect("create work tempdir");
        let archive = work.path().join("folio-mcp-test.tar.gz");
        fs::write(&archive, b"deterministic-release-archive-bytes").expect("write dummy archive");

        // Compute the real digest via the script's own compute_sha256 helper.
        let digest_out = run_bash(
            r#"set -euo pipefail; source "$INSTALL_SH"; compute_sha256 "$ARCHIVE""#,
            &[("INSTALL_SH", &install_sh), ("ARCHIVE", &archive)],
        );
        assert!(
            digest_out.status.success(),
            "compute_sha256 failed: {}",
            String::from_utf8_lossy(&digest_out.stderr)
        );
        let digest = String::from_utf8(digest_out.stdout)
            .expect("utf8 digest")
            .trim()
            .to_string();
        assert_eq!(digest.len(), 64, "expected 64-char SHA-256 hex digest");

        // 1. Valid uppercase digest with binary '*' prefix and CRLF line ending.
        let sums_ok = work.path().join("SHA256SUMS.ok.txt");
        fs::write(
            &sums_ok,
            format!(
                "{}  *folio-mcp-test.tar.gz\r\n",
                digest.to_ascii_uppercase()
            ),
        )
        .expect("write valid sums");
        let ok_out = run_bash(
            r#"set -euo pipefail; source "$INSTALL_SH"; verify_checksum "$SUMS" "folio-mcp-test.tar.gz" "$ARCHIVE""#,
            &[
                ("INSTALL_SH", &install_sh),
                ("SUMS", &sums_ok),
                ("ARCHIVE", &archive),
            ],
        );
        assert!(
            ok_out.status.success(),
            "expected valid uppercase CRLF checksum to pass, stderr: {}",
            String::from_utf8_lossy(&ok_out.stderr)
        );

        // 2. Mismatched digest must fail closed.
        let sums_bad = work.path().join("SHA256SUMS.bad.txt");
        fs::write(
            &sums_bad,
            format!("{}  folio-mcp-test.tar.gz\n", "0".repeat(64)),
        )
        .expect("write mismatched sums");
        let bad_out = run_bash(
            r#"set -euo pipefail; source "$INSTALL_SH"; verify_checksum "$SUMS" "folio-mcp-test.tar.gz" "$ARCHIVE""#,
            &[
                ("INSTALL_SH", &install_sh),
                ("SUMS", &sums_bad),
                ("ARCHIVE", &archive),
            ],
        );
        assert!(
            !bad_out.status.success(),
            "mismatched SHA-256 must fail closed"
        );
        assert!(
            String::from_utf8_lossy(&bad_out.stderr).contains("SHA-256 mismatch"),
            "expected mismatch error, got: {}",
            String::from_utf8_lossy(&bad_out.stderr)
        );

        // 3. Missing entry must fail closed.
        let sums_missing = work.path().join("SHA256SUMS.missing.txt");
        fs::write(&sums_missing, format!("{digest}  other-file.tar.gz\n"))
            .expect("write missing sums");
        let missing_out = run_bash(
            r#"set -euo pipefail; source "$INSTALL_SH"; verify_checksum "$SUMS" "folio-mcp-test.tar.gz" "$ARCHIVE""#,
            &[
                ("INSTALL_SH", &install_sh),
                ("SUMS", &sums_missing),
                ("ARCHIVE", &archive),
            ],
        );
        assert!(
            !missing_out.status.success(),
            "missing SHA-256 entry must fail closed"
        );

        // 4. Malformed digest must fail closed.
        let sums_malformed = work.path().join("SHA256SUMS.malformed.txt");
        fs::write(
            &sums_malformed,
            "not-a-valid-sha256  folio-mcp-test.tar.gz\n",
        )
        .expect("write malformed sums");
        let malformed_out = run_bash(
            r#"set -euo pipefail; source "$INSTALL_SH"; verify_checksum "$SUMS" "folio-mcp-test.tar.gz" "$ARCHIVE""#,
            &[
                ("INSTALL_SH", &install_sh),
                ("SUMS", &sums_malformed),
                ("ARCHIVE", &archive),
            ],
        );
        assert!(
            !malformed_out.status.success(),
            "malformed SHA-256 entry must fail closed"
        );
    }

    #[test]
    fn install_sh_piped_to_bash_still_executes_main() {
        let install_sh =
            fs::read(repo_root().join("scripts/install.sh")).expect("read scripts/install.sh");
        let mut child = Command::new("/bin/bash")
            .args(["-s", "--", "--help"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn /bin/bash -s");

        child
            .stdin
            .as_mut()
            .expect("stdin pipe")
            .write_all(&install_sh)
            .expect("write script to bash stdin");
        let out = child.wait_with_output().expect("wait for bash");
        assert!(
            out.status.success(),
            "piped `install.sh | bash -s -- --help` must succeed, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("folio-mcp installer"),
            "expected usage output when piped to bash, got: {stdout}"
        );
    }

    #[test]
    fn install_sh_zero_arg_main_forwarding_works_under_set_u() {
        let install_sh = repo_root().join("scripts/install.sh");
        let work = TempDir::new().expect("create work tempdir");
        let bin_dir_with_slash = format!("{}/bin/", work.path().display());

        let body = r#"
            set -euo pipefail
            source "$INSTALL_SH"
            BIN_DIR="$BIN_DIR_INPUT"
            RUN_DOCTOR=0
            install_from_release() {
              mkdir -p "$BIN_DIR"
              printf '#!/bin/sh\necho "folio-mcp 0.0.0-test"\n' > "$BIN_DIR/$BIN_NAME"
              chmod +x "$BIN_DIR/$BIN_NAME"
            }
            main
        "#;

        let out = run_bash(
            body,
            &[
                ("INSTALL_SH", &install_sh),
                ("BIN_DIR_INPUT", Path::new(&bin_dir_with_slash)),
            ],
        );
        assert!(
            out.status.success(),
            "zero-arg `main` forwarding must succeed under `set -u`, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            work.path().join("bin/folio-mcp").is_file(),
            "expected fake binary to be installed into normalized BIN_DIR"
        );
    }

    fn prepare_mock_release_fixture_with_version(
        work: &Path,
        install_sh_path: &Path,
        latest_tag: &str,
        binary_version: &str,
        fail_on_download: bool,
    ) -> (PathBuf, PathBuf, PathBuf) {
        let stage_dir = work.join("stage");
        fs::create_dir_all(&stage_dir).expect("create stage dir");
        let fake_bin = stage_dir.join("folio-mcp");
        fs::write(
            &fake_bin,
            format!(
                "#!/bin/sh\nif [ \"${{1:-}}\" = \"--version\" ]; then echo 'folio-mcp {binary_version}'; else echo 'doctor ok'; fi\n"
            ),
        )
        .expect("write fake binary");
        fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755))
            .expect("chmod fake binary");

        let archive_path = work.join("mock-release.tar.gz");
        let tar_status = Command::new("tar")
            .args(["-C"])
            .arg(&stage_dir)
            .args(["-czf"])
            .arg(&archive_path)
            .arg("folio-mcp")
            .status()
            .expect("run tar");
        assert!(tar_status.success(), "tar archive creation failed");

        let digest_out = run_bash(
            r#"set -euo pipefail; source "$INSTALL_SH"; compute_sha256 "$ARCHIVE""#,
            &[("INSTALL_SH", install_sh_path), ("ARCHIVE", &archive_path)],
        );
        assert!(digest_out.status.success(), "compute_sha256 failed");
        let digest = String::from_utf8(digest_out.stdout)
            .expect("utf8 digest")
            .trim()
            .to_string();

        let sums_path = work.join("SHA256SUMS.txt");
        let mut sums = String::new();
        for name in [
            "folio-mcp-x86_64-unknown-linux-gnu.tar.gz",
            "folio-mcp-aarch64-unknown-linux-gnu.tar.gz",
            "folio-mcp-aarch64-apple-darwin.tar.gz",
            "folio-mcp-x86_64-apple-darwin.tar.gz",
        ] {
            let _ = writeln!(sums, "{digest}  {name}");
        }
        fs::write(&sums_path, sums).expect("write SHA256SUMS.txt");

        let mock_bin = work.join("mock-bin");
        fs::create_dir_all(&mock_bin).expect("create mock-bin");
        let mock_curl = mock_bin.join("curl");
        let download_action = if fail_on_download {
            "printf 'unexpected download attempted for %s\\n' \"$url\" >&2; exit 99"
        } else {
            "cp \"$MOCK_ARCHIVE\" \"$out\""
        };
        let sums_action = if fail_on_download {
            "printf 'unexpected sums download attempted for %s\\n' \"$url\" >&2; exit 99"
        } else {
            "cp \"$MOCK_SUMS\" \"$out\""
        };
        fs::write(
            &mock_curl,
            format!(
                concat!(
                    "#!/bin/sh\n",
                    "out=''\nurl=''\nconfig_stdin=0\n",
                    "while [ $# -gt 0 ]; do\n",
                    "  case \"$1\" in\n",
                    "    -o) out=\"$2\"; shift 2 ;;\n",
                    "    -K|--config) if [ \"$2\" = \"-\" ]; then config_stdin=1; fi; shift 2 ;;\n",
                    "    -H|--proto) shift 2 ;;\n",
                    "    -*) shift ;;\n",
                    "    *) url=\"$1\"; shift ;;\n",
                    "  esac\n",
                    "done\n",
                    "if [ \"$config_stdin\" -eq 1 ]; then cat >/dev/null; fi\n",
                    "case \"$url\" in\n",
                    "  */releases/latest) printf '{{\"tag_name\":\"{latest_tag}\"}}\\n' ;;\n",
                    "  *.tar.gz) {download_action} ;;\n",
                    "  *SHA256SUMS.txt) {sums_action} ;;\n",
                    "  *) printf 'unexpected url: %s\\n' \"$url\" >&2; exit 1 ;;\n",
                    "esac\n",
                ),
                latest_tag = latest_tag,
                download_action = download_action,
                sums_action = sums_action,
            ),
        )
        .expect("write mock curl");
        fs::set_permissions(&mock_curl, fs::Permissions::from_mode(0o755))
            .expect("chmod mock curl");

        (archive_path, sums_path, mock_bin)
    }

    fn prepare_mock_release_fixture(
        work: &Path,
        install_sh_path: &Path,
    ) -> (PathBuf, PathBuf, PathBuf) {
        prepare_mock_release_fixture_with_version(
            work,
            install_sh_path,
            "v0.1.0",
            "0.1.0-mock",
            false,
        )
    }

    #[test]
    fn install_sh_zero_arg_piped_to_bash_completes_install() {
        let install_sh_path = repo_root().join("scripts/install.sh");
        let install_sh = fs::read(&install_sh_path).expect("read scripts/install.sh");
        let work = TempDir::new().expect("create work tempdir");
        let (archive_path, sums_path, mock_bin) =
            prepare_mock_release_fixture(work.path(), &install_sh_path);

        let install_bin_dir = work.path().join("installed-bin");
        let path_env = format!(
            "{}:{}",
            mock_bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut child = Command::new("/bin/bash")
            .env("PATH", path_env)
            .env("FOLIO_MCP_BIN_DIR", &install_bin_dir)
            .env("MOCK_ARCHIVE", &archive_path)
            .env("MOCK_SUMS", &sums_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn /bin/bash with zero args");

        child
            .stdin
            .as_mut()
            .expect("stdin pipe")
            .write_all(&install_sh)
            .expect("write install.sh to stdin");
        let out = child.wait_with_output().expect("wait for /bin/bash");
        assert!(
            out.status.success(),
            "zero-arg `install.sh | /bin/bash` must succeed, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let installed = install_bin_dir.join("folio-mcp");
        assert!(
            installed.is_file(),
            "expected installed binary at {}",
            installed.display()
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("folio-mcp 0.1.0-mock"),
            "expected installed version log, got stderr: {stderr}"
        );
    }

    #[test]
    fn install_sh_skips_download_when_already_up_to_date() {
        let install_sh_path = repo_root().join("scripts/install.sh");
        let install_sh = fs::read(&install_sh_path).expect("read scripts/install.sh");
        let work = TempDir::new().expect("create work tempdir");
        let (archive_path, sums_path, mock_bin) = prepare_mock_release_fixture_with_version(
            work.path(),
            &install_sh_path,
            "v0.2.0",
            "0.2.0",
            true,
        );

        let install_bin_dir = work.path().join("installed-bin");
        fs::create_dir_all(&install_bin_dir).expect("create bin dir");
        let existing_bin = install_bin_dir.join("folio-mcp");
        fs::write(&existing_bin, "#!/bin/sh\necho 'folio-mcp 0.2.0'\n").expect("write existing");
        fs::set_permissions(&existing_bin, fs::Permissions::from_mode(0o755))
            .expect("chmod existing");

        let path_env = format!(
            "{}:{}",
            mock_bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut child = Command::new("/bin/bash")
            .env("PATH", path_env)
            .env("FOLIO_MCP_BIN_DIR", &install_bin_dir)
            .env("MOCK_ARCHIVE", &archive_path)
            .env("MOCK_SUMS", &sums_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn /bin/bash");
        child
            .stdin
            .as_mut()
            .expect("stdin pipe")
            .write_all(&install_sh)
            .expect("write script");
        let out = child.wait_with_output().expect("wait");
        assert!(
            out.status.success(),
            "already-up-to-date run must succeed without downloading, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stderr.contains("Already up to date"),
            "expected 'Already up to date' log, got stderr: {stderr}"
        );
        assert!(
            !stdout.contains("mcpServers"),
            "up-to-date run should not spam first-time MCP config snippet, got stdout: {stdout}"
        );
    }

    #[test]
    fn install_sh_upgrades_older_version_in_place_and_force_reinstalls() {
        let install_sh_path = repo_root().join("scripts/install.sh");
        let work = TempDir::new().expect("create work tempdir");
        let (archive_path, sums_path, mock_bin) = prepare_mock_release_fixture_with_version(
            work.path(),
            &install_sh_path,
            "v0.2.0",
            "0.2.0",
            false,
        );

        let install_bin_dir = work.path().join("installed-bin");
        fs::create_dir_all(&install_bin_dir).expect("create bin dir");
        let existing_bin = install_bin_dir.join("folio-mcp");
        fs::write(&existing_bin, "#!/bin/sh\necho 'folio-mcp 0.1.0'\n").expect("write old bin");
        fs::set_permissions(&existing_bin, fs::Permissions::from_mode(0o755))
            .expect("chmod old bin");

        let path_env = format!(
            "{}:{}",
            mock_bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        // 1. In-place upgrade from v0.1.0 -> v0.2.0.
        let upgrade_out = Command::new("/bin/bash")
            .arg(&install_sh_path)
            .args(["--no-doctor"])
            .env("PATH", &path_env)
            .env("FOLIO_MCP_BIN_DIR", &install_bin_dir)
            .env("MOCK_ARCHIVE", &archive_path)
            .env("MOCK_SUMS", &sums_path)
            .output()
            .expect("run upgrade");
        assert!(
            upgrade_out.status.success(),
            "upgrade failed: {}",
            String::from_utf8_lossy(&upgrade_out.stderr)
        );
        let upgrade_stderr = String::from_utf8_lossy(&upgrade_out.stderr);
        assert!(
            upgrade_stderr.contains("Updating folio-mcp: v0.1.0 -> v0.2.0"),
            "expected upgrade message, got: {upgrade_stderr}"
        );
        assert!(
            upgrade_stderr.contains("Updated:"),
            "expected Updated summary, got: {upgrade_stderr}"
        );
        let ver_out = Command::new(&existing_bin)
            .arg("--version")
            .output()
            .expect("run upgraded binary");
        assert_eq!(
            String::from_utf8_lossy(&ver_out.stdout).trim(),
            "folio-mcp 0.2.0"
        );

        // 2. --force reinstalls even when installed version already equals target tag.
        let force_out = Command::new("/bin/bash")
            .arg(&install_sh_path)
            .args(["--force", "--no-doctor"])
            .env("PATH", &path_env)
            .env("FOLIO_MCP_BIN_DIR", &install_bin_dir)
            .env("MOCK_ARCHIVE", &archive_path)
            .env("MOCK_SUMS", &sums_path)
            .output()
            .expect("run force reinstall");
        assert!(
            force_out.status.success(),
            "--force reinstall failed: {}",
            String::from_utf8_lossy(&force_out.stderr)
        );
        let force_stderr = String::from_utf8_lossy(&force_out.stderr);
        assert!(
            force_stderr.contains("Reinstalling folio-mcp (v0.2.0)"),
            "expected reinstall message, got: {force_stderr}"
        );
        assert!(
            force_stderr.contains("Reinstalled:"),
            "expected Reinstalled summary, got: {force_stderr}"
        );
    }

    #[test]
    fn install_sh_passes_gh_token_via_stdin_config_and_falls_back_on_auth_failure() {
        let install_sh_path = repo_root().join("scripts/install.sh");
        let work = TempDir::new().expect("create work tempdir");
        let mock_bin = work.path().join("mock-bin");
        fs::create_dir_all(&mock_bin).expect("create mock-bin");
        let argv_log = work.path().join("curl-argv.log");
        let stdin_log = work.path().join("curl-stdin.log");
        let mock_curl = mock_bin.join("curl");
        fs::write(
            &mock_curl,
            concat!(
                "#!/bin/sh\n",
                "printf '%s\\n' \"$*\" >> \"$ARGV_LOG\"\n",
                "config_stdin=0\n",
                "while [ $# -gt 0 ]; do\n",
                "  case \"$1\" in\n",
                "    -K|--config) if [ \"$2\" = \"-\" ]; then config_stdin=1; fi; shift 2 ;;\n",
                "    -H|--proto) shift 2 ;;\n",
                "    *) shift ;;\n",
                "  esac\n",
                "done\n",
                "if [ \"$config_stdin\" -eq 1 ]; then\n",
                "  cat >> \"$STDIN_LOG\"\n",
                "  exit 22\n",
                "fi\n",
                "printf '{\"tag_name\":\"v0.2.1\"}\\n'\n",
            ),
        )
        .expect("write mock curl");
        fs::set_permissions(&mock_curl, fs::Permissions::from_mode(0o755))
            .expect("chmod mock curl");

        let path_env = format!(
            "{}:{}",
            mock_bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let out = Command::new("/bin/bash")
            .args([
                "-c",
                r#"set -euo pipefail; source "$INSTALL_SH"; resolve_latest_tag"#,
            ])
            .env("PATH", path_env)
            .env("INSTALL_SH", &install_sh_path)
            .env("GH_TOKEN", "ghp_secret_test_token_12345")
            .env("ARGV_LOG", &argv_log)
            .env("STDIN_LOG", &stdin_log)
            .output()
            .expect("run resolve_latest_tag");

        assert!(
            out.status.success(),
            "resolve_latest_tag should fall back to unauthenticated request when auth fails, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "v0.2.1");

        let recorded_argv = fs::read_to_string(&argv_log).expect("read argv log");
        assert!(
            !recorded_argv.contains("ghp_secret_test_token_12345"),
            "GH_TOKEN must never appear in curl argv: {recorded_argv}"
        );
        let recorded_stdin = fs::read_to_string(&stdin_log).expect("read stdin log");
        assert!(
            recorded_stdin.contains("Authorization: Bearer ghp_secret_test_token_12345"),
            "GH_TOKEN should be passed via curl stdin config (-K -), got: {recorded_stdin}"
        );
    }
}

#[cfg(windows)]
mod windows_install_ps1_tests {
    use std::process::Command;

    use super::repo_root;

    const PS_HARNESS: &str = r#"
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'

            $tokens = $null
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($env:INSTALL_PS1, [ref]$tokens, [ref]$errors)
            if ($errors.Count -gt 0) {
              throw "ParseFile errors: $($errors -join '; ')"
            }
            $rawText = [System.Text.Encoding]::UTF8.GetString([System.IO.File]::ReadAllBytes($env:INSTALL_PS1))
            $inTokens = $null
            $inErrors = $null
            [System.Management.Automation.Language.Parser]::ParseInput($rawText, [ref]$inTokens, [ref]$inErrors) | Out-Null
            if ($inErrors.Count -gt 0) {
              throw "ParseInput errors (simulating irm | iex): $($inErrors -join '; ')"
            }
            $funcs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
            foreach ($f in $funcs) {
              Invoke-Expression $f.Extent.Text
            }

            Initialize-TlsProtocol

            $entries = @(Split-PathEntries 'C:\Tools\Bin; ;C:/Users/Test/AppData/Local/Programs/folio-mcp/; "C:\Quoted Path\folio-mcp\" ;')
            if ($entries.Count -ne 3) { throw "Expected 3 entries, got $($entries.Count)" }
            if (-not (Test-PathContainsDir -Entries $entries -Dir "c:\users\test\appdata\local\programs\folio-mcp")) {
              throw "Expected case-insensitive forward-slash entry vs backslash dir PATH match"
            }
            if (-not (Test-PathContainsDir -Entries $entries -Dir "C:/Tools/Bin/")) {
              throw "Expected backslash entry vs forward-slash dir PATH match"
            }
            if (-not (Test-PathContainsDir -Entries $entries -Dir "C:\Quoted Path\folio-mcp")) {
              throw "Expected quoted PATH entry match"
            }
            if (Test-PathContainsDir -Entries $entries -Dir "C:\Other") {
              throw "Unexpected PATH match"
            }
            if (Test-PathContainsDir -Entries @() -Dir "C:\Tools\Bin") {
              throw "Unexpected empty PATH match"
            }

            $workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("folio-ps-test-" + [Guid]::NewGuid().ToString("N"))
            New-Item -ItemType Directory -Force -Path $workDir | Out-Null
            try {
              if ($null -ne (Get-InstalledVersion -BinaryPath (Join-Path $workDir "missing.exe"))) {
                throw "Expected null for missing binary"
              }

              $fakeCmd = Join-Path $workDir "fake-folio.cmd"
              [System.IO.File]::WriteAllText($fakeCmd, "@echo off`r`necho folio-mcp 0.1.0`r`n")
              $detected = Get-InstalledVersion -BinaryPath $fakeCmd
              if ($detected -ne "v0.1.0") {
                throw "Expected v0.1.0 from Get-InstalledVersion, got '$detected'"
              }

              $badCmd = Join-Path $workDir "bad-folio.cmd"
              [System.IO.File]::WriteAllText($badCmd, "@echo off`r`nexit /b 1`r`n")
              if ($null -ne (Get-InstalledVersion -BinaryPath $badCmd)) {
                throw "Expected null for non-zero exit binary"
              }

              $stderrVerCmd = Join-Path $workDir "stderr-folio.cmd"
              [System.IO.File]::WriteAllText($stderrVerCmd, "@echo off`r`necho warn: harmless stderr 1>&2`r`necho folio-mcp 0.3.0`r`n")
              $detectedStderr = Get-InstalledVersion -BinaryPath $stderrVerCmd
              if ($detectedStderr -ne "v0.3.0") {
                throw "Expected v0.3.0 from Get-InstalledVersion with stderr output, got '$detectedStderr'"
              }
              if ($ErrorActionPreference -ne 'Stop') {
                throw "Get-InstalledVersion did not restore ErrorActionPreference"
              }

              $verifiedOut = Get-VerifiedVersionOutput -BinaryPath $stderrVerCmd
              if ($verifiedOut -ne "folio-mcp 0.3.0") {
                throw "Expected 'folio-mcp 0.3.0' from Get-VerifiedVersionOutput, got '$verifiedOut'"
              }
              $threwOnBadVer = $false
              try {
                Get-VerifiedVersionOutput -BinaryPath $badCmd | Out-Null
              } catch {
                $threwOnBadVer = $true
              }
              if (-not $threwOnBadVer) {
                throw "Get-VerifiedVersionOutput must fail when --version exits non-zero"
              }

              $stderrCargoOk = Join-Path $workDir "fake-cargo-ok.cmd"
              [System.IO.File]::WriteAllText($stderrCargoOk, "@echo off`r`necho Compiling folio-mcp v0.3.0 1>&2`r`nexit /b 0`r`n")
              Invoke-CargoInstall -CargoArgs @("install") -CargoCommand $stderrCargoOk
              if ($ErrorActionPreference -ne 'Stop') {
                throw "Invoke-CargoInstall did not restore ErrorActionPreference"
              }

              $stderrCargoFail = Join-Path $workDir "fake-cargo-fail.cmd"
              [System.IO.File]::WriteAllText($stderrCargoFail, "@echo off`r`necho error: build failed 1>&2`r`nexit /b 101`r`n")
              $threwOnCargoFail = $false
              try {
                Invoke-CargoInstall -CargoArgs @("install") -CargoCommand $stderrCargoFail
              } catch {
                $threwOnCargoFail = $true
              }
              if (-not $threwOnCargoFail) {
                throw "Invoke-CargoInstall must throw when cargo exits non-zero"
              }

              $badDoctorCmd = Join-Path $workDir "bad-doctor.cmd"
              [System.IO.File]::WriteAllText($badDoctorCmd, "@echo off`r`necho Error: broken config.toml 1>&2`r`nexit /b 1`r`n")
              Invoke-DoctorBestEffort -BinaryPath $badDoctorCmd
              if ($LASTEXITCODE -ne 0) {
                throw "Invoke-DoctorBestEffort must reset LASTEXITCODE to 0, got $LASTEXITCODE"
              }
              if ($ErrorActionPreference -ne 'Stop') {
                throw "Invoke-DoctorBestEffort did not restore ErrorActionPreference"
              }

              $binDir = Join-Path $workDir "bin"
              New-Item -ItemType Directory -Force -Path $binDir | Out-Null
              $staleOld = Join-Path $binDir ".folio-mcp.old.deadbeef.exe"
              [System.IO.File]::WriteAllText($staleOld, "stale")
              $src1 = Join-Path $workDir "src1.exe"
              $src2 = Join-Path $workDir "src2.exe"
              $dest = Join-Path $binDir "folio-mcp.exe"
              [System.IO.File]::WriteAllText($src1, "binary-v1")
              [System.IO.File]::WriteAllText($src2, "binary-v2")

              Install-BinaryAtomic -SourcePath $src1 -DestinationPath $dest
              if ([System.IO.File]::ReadAllText($dest) -ne "binary-v1") {
                throw "Fresh Install-BinaryAtomic did not write expected content"
              }
              if (Test-Path -LiteralPath $staleOld) {
                throw "Install-BinaryAtomic should sweep stale .folio-mcp.old.*.exe files"
              }

              Install-BinaryAtomic -SourcePath $src2 -DestinationPath $dest
              if ([System.IO.File]::ReadAllText($dest) -ne "binary-v2") {
                throw "In-place Install-BinaryAtomic did not replace existing file"
              }

              $dirTarget = Join-Path $workDir "target-is-dir"
              New-Item -ItemType Directory -Force -Path $dirTarget | Out-Null
              $threwOnDir = $false
              try {
                Install-BinaryAtomic -SourcePath $src2 -DestinationPath $dirTarget
              } catch {
                $threwOnDir = $true
              }
              if (-not $threwOnDir) {
                throw "Install-BinaryAtomic must fail when target is a directory"
              }

              $rbDir1 = Join-Path $workDir "rollback-ok"
              New-Item -ItemType Directory -Force -Path $rbDir1 | Out-Null
              $rbDest1 = Join-Path $rbDir1 "folio-mcp.exe"
              [System.IO.File]::WriteAllText($rbDest1, "binary-old-1")
              $script:moveCallCount = 0
              $script:failRollback = $false
              function Move-Item {
                param(
                  [string]$LiteralPath,
                  [string]$Destination,
                  [switch]$Force
                )
                $script:moveCallCount += 1
                if ($script:moveCallCount -eq 2) {
                  throw "Simulated lock moving staged binary into place"
                }
                if ($script:failRollback -and $script:moveCallCount -eq 3) {
                  throw "Simulated lock restoring backup binary"
                }
                Microsoft.PowerShell.Management\Move-Item -LiteralPath $LiteralPath -Destination $Destination -Force:$Force
              }
              try {
                $threwRb1 = $false
                try {
                  Install-BinaryAtomic -SourcePath $src2 -DestinationPath $rbDest1
                } catch {
                  $threwRb1 = $true
                }
                if (-not $threwRb1) {
                  throw "Install-BinaryAtomic must throw when staged Move-Item fails"
                }
                if ([System.IO.File]::ReadAllText($rbDest1) -ne "binary-old-1") {
                  throw "Install-BinaryAtomic must restore previous binary on rollback"
                }
                $leftoverTmp1 = @(Get-ChildItem -LiteralPath $rbDir1 -Filter ".folio-mcp.tmp.*.exe" -File -Force)
                if ($leftoverTmp1.Count -ne 0) {
                  throw "Install-BinaryAtomic leaked staged temp file after rollback"
                }
                $leftoverOld1 = @(Get-ChildItem -LiteralPath $rbDir1 -Filter ".folio-mcp.old.*.exe" -File -Force)
                if ($leftoverOld1.Count -ne 0) {
                  throw "Install-BinaryAtomic left backup file after successful rollback"
                }

                $rbDir2 = Join-Path $workDir "rollback-fail"
                New-Item -ItemType Directory -Force -Path $rbDir2 | Out-Null
                $rbDest2 = Join-Path $rbDir2 "folio-mcp.exe"
                [System.IO.File]::WriteAllText($rbDest2, "binary-old-2")
                $script:moveCallCount = 0
                $script:failRollback = $true
                $threwRb2 = $false
                try {
                  Install-BinaryAtomic -SourcePath $src2 -DestinationPath $rbDest2
                } catch {
                  $threwRb2 = $true
                }
                if (-not $threwRb2) {
                  throw "Install-BinaryAtomic must throw when both move and rollback fail"
                }
                if (Test-Path -LiteralPath $rbDest2 -PathType Leaf) {
                  throw "Destination should not exist when both staged move and rollback failed"
                }
                $leftoverTmp2 = @(Get-ChildItem -LiteralPath $rbDir2 -Filter ".folio-mcp.tmp.*.exe" -File -Force)
                if ($leftoverTmp2.Count -ne 0) {
                  throw "Install-BinaryAtomic leaked staged temp file when rollback failed"
                }
                $preservedBackups = @(Get-ChildItem -LiteralPath $rbDir2 -Filter ".folio-mcp.old.*.exe" -File -Force)
                if ($preservedBackups.Count -ne 1) {
                  throw "Install-BinaryAtomic must preserve backup file when rollback fails (found $($preservedBackups.Count))"
                }
                if ([System.IO.File]::ReadAllText($preservedBackups[0].FullName) -ne "binary-old-2") {
                  throw "Preserved backup content did not match original binary"
                }
              } finally {
                Remove-Item -Path Function:\Move-Item -Force -ErrorAction SilentlyContinue
              }
            } finally {
              if (Test-Path -LiteralPath $workDir) {
                Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
              }
            }
        "#;

    fn run_ps_harness(shell: &str) {
        let install_ps1 = repo_root().join("scripts/install.ps1");
        let out = Command::new(shell)
            .args(["-NoProfile", "-NonInteractive", "-Command", PS_HARNESS])
            .env("INSTALL_PS1", &install_ps1)
            .output()
            .unwrap_or_else(|e| panic!("failed to run {shell}: {e}"));
        assert!(
            out.status.success(),
            "{shell} harness failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn install_ps1_helpers_work_on_windows_powershell_5_1_and_pwsh() {
        run_ps_harness("powershell");
        if Command::new("pwsh")
            .arg("-Version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            run_ps_harness("pwsh");
        }
    }
}
