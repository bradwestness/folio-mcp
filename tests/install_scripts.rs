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

    fn prepare_mock_release_fixture(
        work: &Path,
        install_sh_path: &Path,
    ) -> (PathBuf, PathBuf, PathBuf) {
        let stage_dir = work.join("stage");
        fs::create_dir_all(&stage_dir).expect("create stage dir");
        let fake_bin = stage_dir.join("folio-mcp");
        fs::write(
            &fake_bin,
            "#!/bin/sh\nif [ \"${1:-}\" = \"--version\" ]; then echo 'folio-mcp 0.1.0-mock'; else echo 'doctor ok'; fi\n",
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
        fs::write(
            &mock_curl,
            concat!(
                "#!/bin/sh\n",
                "out=''\nurl=''\n",
                "while [ $# -gt 0 ]; do\n",
                "  case \"$1\" in\n",
                "    -o) out=\"$2\"; shift 2 ;;\n",
                "    -H|--proto) shift 2 ;;\n",
                "    -*) shift ;;\n",
                "    *) url=\"$1\"; shift ;;\n",
                "  esac\n",
                "done\n",
                "case \"$url\" in\n",
                "  */releases/latest) printf '{\"tag_name\":\"v0.1.0\"}\\n' ;;\n",
                "  *.tar.gz) cp \"$MOCK_ARCHIVE\" \"$out\" ;;\n",
                "  *SHA256SUMS.txt) cp \"$MOCK_SUMS\" \"$out\" ;;\n",
                "  *) printf 'unexpected url: %s\\n' \"$url\" >&2; exit 1 ;;\n",
                "esac\n",
            ),
        )
        .expect("write mock curl");
        fs::set_permissions(&mock_curl, fs::Permissions::from_mode(0o755))
            .expect("chmod mock curl");

        (archive_path, sums_path, mock_bin)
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
}

#[cfg(windows)]
mod windows_install_ps1_tests {
    use std::process::Command;

    use super::repo_root;

    fn run_ps_harness(shell: &str) {
        let install_ps1 = repo_root().join("scripts/install.ps1");
        let harness = r#"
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
        "#;

        let out = Command::new(shell)
            .args(["-NoProfile", "-NonInteractive", "-Command", harness])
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
