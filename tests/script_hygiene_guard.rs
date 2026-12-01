use birkin::pre_tool_guard::evaluate_pre_tool_call;
use birkin::script_guard::evaluate_script_hygiene_summary;
use serde_json::json;
use std::path::Path;

#[test]
fn blocks_non_ascii_bytes_in_ps1_files() {
    let dec = evaluate_pre_tool_call(
        "write_file",
        &json!({
            "path": "/tmp/setup/20-privacy.ps1",
            "content": "# Windows setup — with em-dash\nWrite-Host 'ok'\n"
        }),
        None,
        None,
        &[],
    );
    assert!(dec.is_blocked());
    assert_eq!(dec.rule.as_deref(), Some("PRETOOL_PS1_NON_ASCII"));
}

#[test]
fn blocks_debug_dryrun_apply_gate_in_release_ps1() {
    let dec = evaluate_pre_tool_call(
        "write_file",
        &json!({
            "path": "/tmp/setup/run-all.ps1",
            "content": "if (-not $Apply) { Write-Host '[dry-run] re-run with -Apply to execute' }\n"
        }),
        None,
        None,
        &[],
    );
    assert!(dec.is_blocked());
    assert_eq!(dec.rule.as_deref(), Some("PRETOOL_PS1_DEBUG_DRYRUN_GATE"));
}

#[test]
fn blocks_unbounded_add_windows_capability_online() {
    let dec = evaluate_pre_tool_call(
        "write_file",
        &json!({
            "path": "/tmp/setup/30-apps.ps1",
            "content": "try { Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 } catch {}\n"
        }),
        None,
        None,
        &[],
    );
    assert!(dec.is_blocked());
    assert_eq!(dec.rule.as_deref(), Some("PRETOOL_PS1_UNBOUNDED_CAPABILITY"));

    let bounded = evaluate_pre_tool_call(
        "write_file",
        &json!({
            "path": "/tmp/setup/30-apps.ps1",
            "content": "$j = Start-Job { Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 }\nWait-Job -Job $j -Timeout 120 | Out-Null\n"
        }),
        None,
        None,
        &[],
    );
    assert!(!bounded.is_blocked(), "bounded capability must be allowed: {bounded:?}");
}

#[test]
fn blocks_unguarded_protected_win11_registry_writes_and_allows_try_guarded() {
    // Exact regression: raw Set-ItemProperty on TaskbarDa in a Trauma delivery script
    let bad_py = evaluate_pre_tool_call(
        "write_file",
        &json!({
            "path": "/tmp/publish_trauma.py",
            "content": "cmd = \"Set-ItemProperty -Path 'HKCU:\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\Advanced' -Name 'TaskbarDa' -Value 0 -Type DWord;\"\n"
        }),
        None,
        None,
        &[],
    );
    assert!(bad_py.is_blocked());
    assert_eq!(bad_py.rule.as_deref(), Some("PRETOOL_PS1_UNGUARDED_PROTECTED_REG"));

    // Exact regression: raw New-ItemProperty on HKLM:\SOFTWARE\Policies\Microsoft\Dsh
    let bad_ps1 = evaluate_pre_tool_call(
        "write_file",
        &json!({
            "path": "/tmp/setup/20-privacy.ps1",
            "content": "New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Dsh' -Name 'AllowNewsAndInterests' -Value 0 -Force\n"
        }),
        None,
        None,
        &[],
    );
    assert!(bad_ps1.is_blocked());
    assert_eq!(bad_ps1.rule.as_deref(), Some("PRETOOL_PS1_UNGUARDED_PROTECTED_REG"));

    // Properly try/catch-guarded helper must pass
    let good_ps1 = evaluate_pre_tool_call(
        "write_file",
        &json!({
            "path": "/tmp/setup/20-privacy.ps1",
            "content": "try {\n    New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Dsh' -Name 'AllowNewsAndInterests' -Value 0 -Force | Out-Null\n} catch {\n    Write-Warning 'skip protected key'\n}\n"
        }),
        None,
        None,
        &[],
    );
    assert!(!good_ps1.is_blocked(), "try/catch-guarded write must pass: {good_ps1:?}");
}

#[test]
fn blocks_crammed_mutating_ps_oneliner_in_scripts_markdown_and_terminal() {
    let crammed = "Set-Location 'C:\\setup'; Set-Service -Name sshd -StartupType Automatic; $k='C:\\ProgramData\\ssh\\key'; New-Item -Path $k -Force; & icacls.exe $k /inheritance:r; Write-Host 'done'";
    let d_term = evaluate_pre_tool_call(
        "terminal",
        &json!({ "command": crammed }),
        None,
        None,
        &[],
    );
    assert!(d_term.is_blocked());
    assert_eq!(d_term.rule.as_deref(), Some("PRETOOL_AD_HOC_CRAMMED_ONELINER"));

    let d_md = evaluate_pre_tool_call(
        "write_file",
        &json!({
            "path": "/tmp/notes/setup.md",
            "content": format!("# Setup\n```powershell\n{crammed}\n```\n")
        }),
        None,
        None,
        &[],
    );
    assert!(d_md.is_blocked());
    assert_eq!(d_md.rule.as_deref(), Some("PRETOOL_AD_HOC_CRAMMED_ONELINER"));

    // Markdown prose mentioning Add-WindowsCapability -Online outside code fences must pass
    let d_md_prose = evaluate_pre_tool_call(
        "write_file",
        &json!({
            "path": "/tmp/notes/SKILL.md",
            "content": "# Rule\nNever run unbounded `Add-WindowsCapability -Online` before bootstrap.\n"
        }),
        None,
        None,
        &[],
    );
    assert!(!d_md_prose.is_blocked(), "markdown prose must not false-positive: {d_md_prose:?}");

    // Git commit messages referencing the rule must not false-positive
    let d_git = evaluate_pre_tool_call(
        "terminal",
        &json!({
            "command": "git commit -S -m 'feat: block unbounded Add-WindowsCapability -Online and TaskbarDa writes'"
        }),
        None,
        None,
        &[],
    );
    assert!(!d_git.is_blocked(), "git commit message must not false-positive: {d_git:?}");
}

#[test]
fn summary_matches_lean_contract_conjunction() {
    let clean = evaluate_script_hygiene_summary(
        Path::new("scripts/20-privacy.ps1"),
        "try { Set-ItemProperty -Path 'HKCU:\\Software\\Test' -Name 'TaskbarDa' -Value 0 } catch {}\n",
    );
    assert!(clean.admitted());

    let dirty = evaluate_script_hygiene_summary(
        Path::new("scripts/20-privacy.ps1"),
        "Set-ItemProperty -Path 'HKCU:\\Software\\Test' -Name 'TaskbarDa' -Value 0\n",
    );
    assert!(!dirty.admitted());
    assert!(!dirty.protected_reg_guarded);
}
