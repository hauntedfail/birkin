//! Fail-closed pre-tool-call mechanical guards for Hermes Agent & coding delegates.
//!
//! Blocks known operational failure modes BEFORE execution:
//! 1. Interactive macOS auth-prompt commands (`sfltool dumpbtm`, `osascript ... with
//!    administrator privileges`, `security authorizationdb write`) with suppressed stderr,
//!    uncached inline queries, or repeated invocations in the same session.
//! 2. Remote deploy hygiene hazards: macOS `tar` piped over SSH without `COPYFILE_DISABLE=1`
//!    (AppleDouble `._*` leakage) and `git archive | ssh ... tar -xf` overlays onto git trees.
//! 3. Weakening `.birkin/config.yaml` (`check_ci_parity: false` when CI workflows exist).
//! 4. Exposing configured internal host aliases in user-facing UI/public files.

use crate::gate_audit::{
    extract_verify_like_ci_commands, is_birkin_spec_path, is_public_surface_path,
};
use crate::project_models::find_repo_root;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PreToolDecision {
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl PreToolDecision {
    pub fn allow() -> Self {
        Self {
            action: "allow".into(),
            rule: None,
            message: None,
        }
    }

    pub fn block(rule: &str, message: impl Into<String>) -> Self {
        Self {
            action: "block".into(),
            rule: Some(rule.into()),
            message: Some(message.into()),
        }
    }

    pub fn is_blocked(&self) -> bool {
        self.action == "block"
    }
}

fn extract_str<'a>(args: &'a Value, keys: &[&str]) -> Option<&'a str> {
    let obj = args.as_object()?;
    for key in keys {
        if let Some(s) = obj.get(*key).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                return Some(s);
            }
        }
    }
    None
}

fn load_session_counts(state_path: &Path) -> Map<String, Value> {
    fs::read_to_string(state_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn record_session_count(state_path: &Path, key: &str) -> u64 {
    let mut map = load_session_counts(state_path);
    let prev = map.get(key).and_then(Value::as_u64).unwrap_or(0);
    let next = prev + 1;
    map.insert(key.to_string(), json!(next));
    if let Some(parent) = state_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(serialized) = serde_json::to_string_pretty(&Value::Object(map)) {
        let _ = fs::write(state_path, serialized);
    }
    prev
}

fn segment_is_tar_create(segment: &str) -> bool {
    let tokens: Vec<&str> = segment.split_whitespace().collect();
    let Some(tar_idx) = tokens
        .iter()
        .position(|tok| *tok == "tar" || tok.ends_with("/tar"))
    else {
        return false;
    };
    for (offset, tok) in tokens[tar_idx + 1..].iter().enumerate() {
        if *tok == "--" {
            break;
        }
        if *tok == "--create" {
            return true;
        }
        if tok.starts_with('-') && !tok.starts_with("--") {
            if tok[1..].contains('c') {
                return true;
            }
            continue;
        }
        if offset == 0
            && tok.starts_with('c')
            && tok.contains('f')
            && tok.chars().all(|c| c.is_ascii_lowercase())
        {
            return true;
        }
    }
    false
}

fn is_tar_create_command(cmd: &str) -> bool {
    for line in cmd.lines() {
        for piece in line.split(&[';', '|', '&'][..]) {
            if segment_is_tar_create(piece) {
                return true;
            }
        }
    }
    false
}

fn check_terminal_command(
    cmd: &str,
    session_id: Option<&str>,
    state_dir: Option<&Path>,
    is_macos: bool,
) -> PreToolDecision {
    let low = cmd.to_ascii_lowercase();

    // 1. Interactive macOS auth-prompting commands
    let is_sfltool_dumpbtm = Regex::new(r"\bsfltool\b[^\n;|&]*\bdumpbtm\b")
        .unwrap()
        .is_match(&low);
    let is_sfltool_reset = Regex::new(r"\bsfltool\b[^\n;|&]*\b(resetbtm|clear|resetlist)\b")
        .unwrap()
        .is_match(&low);
    let is_osascript_admin =
        low.contains("osascript") && low.contains("with administrator privileges");
    let is_authdb_write = low.contains("security")
        && low.contains("authorizationdb")
        && low.contains("write");
    let is_auth_cmd =
        is_sfltool_dumpbtm || is_sfltool_reset || is_osascript_admin || is_authdb_write;

    if is_auth_cmd {
        let hides_stderr = low.contains("2>/dev/null")
            || low.contains("2> /dev/null")
            || low.contains("2>&-")
            || low.contains("&>/dev/null")
            || low.contains("|| true")
            || low.contains("|| :");
        // Allow `sudo -n -l ... >/dev/null 2>&1` pre-flight probes, which never prompt.
        let is_sudo_probe_only =
            low.contains("sudo -n -l") && !low.contains("sudo -n /usr/bin/sfltool") && !low.contains("&& sfltool");
        if hides_stderr && !is_sudo_probe_only {
            return PreToolDecision::block(
                "PRETOOL_AUTH_STDERR_SUPPRESSED",
                "[birkin pre-tool] Blocked auth-prompting macOS command with suppressed stderr (`2>/dev/null`) or swallowed error (`|| true`). Inspect non-privileged surfaces first, preserve stderr and exit status, and capture output once to a scratch file.",
            );
        }

        let uses_noninteractive_sudo = low.contains("sudo -n");
        if is_sfltool_dumpbtm && !uses_noninteractive_sudo {
            let captures_to_file =
                cmd.contains('>') || low.contains("| tee ") || low.contains("|tee ");
            if !captures_to_file {
                return PreToolDecision::block(
                    "PRETOOL_AUTH_UNCACHED_DUMPBTM",
                    "[birkin pre-tool] Blocked uncached `sfltool dumpbtm`. Check non-privileged autostart surfaces first; if `dumpbtm` is genuinely needed without passwordless `sudo -n`, redirect full output once to a scratch file (e.g. `sfltool dumpbtm > \"$TMPDIR/btm-dump.txt\"`) and query the saved file instead of re-invoking.",
                );
            }
            if let (Some(sid), Some(dir)) = (session_id.filter(|s| !s.trim().is_empty()), state_dir)
            {
                let state_path = dir.join("birkin-pretool-state.json");
                let key = format!("auth_dumpbtm:{sid}");
                let prior = record_session_count(&state_path, &key);
                if prior >= 1 {
                    return PreToolDecision::block(
                        "PRETOOL_AUTH_REPEAT_BLOCKED",
                        "[birkin pre-tool] Blocked repeated non-sudo `sfltool dumpbtm` in the same session to prevent SecurityAgent modal storms. Query the previously captured scratch file or ask the owner once with full disclosure.",
                    );
                }
            }
        }
    }

    // 2. Remote deploy hygiene: git archive tar overlay & macOS tar -c without COPYFILE_DISABLE=1
    let is_git_archive_tar_overlay = Regex::new(
        r"\bgit\b[^\n]*\barchive\b[^\n]*\|[^\n]*\bssh\b[^\n]*\btar\b[^\n]*(?:-[a-z]*x|\bx[a-z]*f)",
    )
    .unwrap()
    .is_match(&low);
    if is_git_archive_tar_overlay {
        return PreToolDecision::block(
            "PRETOOL_UNSAFE_DEPLOY_TAR_OVERLAY",
            "[birkin pre-tool] Blocked `git archive | ssh ... tar -xf` overlay deploy. Overlaying tarballs leaves remote `.git` HEAD stale and tracked files dirty. Push signed commits and deploy via git (`git fetch origin && git pull --ff-only origin main`), then verify `git rev-parse HEAD`, clean `git status --porcelain`, and zero `._*` files.",
        );
    }

    let is_tar_create = is_tar_create_command(cmd);
    let is_piped_to_ssh = Regex::new(r"\btar\b[^\n]*\|[^\n]*\bssh\b")
        .unwrap()
        .is_match(&low);
    if is_tar_create && (is_macos || is_piped_to_ssh) && !cmd.contains("COPYFILE_DISABLE=1") {
        return PreToolDecision::block(
            "PRETOOL_UNSAFE_DEPLOY_TAR_OVERLAY",
            "[birkin pre-tool] Blocked `tar -c` archive creation without `COPYFILE_DISABLE=1` (causes macOS AppleDouble `._*` metadata pollution). Prefix with `COPYFILE_DISABLE=1` (and use fast-forward git pull instead of tarball overlays for git repositories).",
        );
    }

    PreToolDecision::allow()
}

fn spec_repo_root(path: &Path) -> PathBuf {
    let norm = path.to_string_lossy().replace('\\', "/");
    if norm.ends_with("/.birkin/config.yaml") || norm.ends_with("/.birkin/config.yml") {
        if let Some(root) = path.parent().and_then(Path::parent) {
            return root.to_path_buf();
        }
    } else if norm.ends_with("/birkin.yaml") {
        if let Some(root) = path.parent() {
            return root.to_path_buf();
        }
    }
    find_repo_root(path)
}

fn check_file_edit(args: &Value, forbid_public_tokens: &[String]) -> PreToolDecision {
    let Some(raw_path) = extract_str(args, &["path", "file_path"]) else {
        return PreToolDecision::allow();
    };
    let path = PathBuf::from(raw_path.trim());
    let content = extract_str(args, &["content", "new_string", "patch"]).unwrap_or("");
    if content.is_empty() {
        return PreToolDecision::allow();
    }

    // 3. Prevent weakening `.birkin/config.yaml` (`check_ci_parity: false` when CI exists)
    if is_birkin_spec_path(&path) {
        let disables_ci_parity = Regex::new(r"(?m)^\s*check_ci_parity\s*:\s*false\b")
            .unwrap()
            .is_match(content);
        if disables_ci_parity {
            let repo_root = spec_repo_root(&path);
            let ci_cmds = extract_verify_like_ci_commands(&repo_root);
            if !ci_cmds.is_empty() {
                return PreToolDecision::block(
                    "PRETOOL_BIRKIN_GATE_WEAKENING",
                    format!(
                        "[birkin pre-tool] Blocked setting `check_ci_parity: false` in {}: repository defines {} CI verification command(s) (first in {}). Keep `check_ci_parity: true` and mirror CI commands in verify.commands.",
                        path.display(),
                        ci_cmds.len(),
                        ci_cmds[0].0
                    ),
                );
            }
        }
    }

    // 4. Prevent exposing configured internal host aliases on user-facing/public surfaces
    let norm = raw_path.replace('\\', "/");
    if is_public_surface_path(&norm) && !forbid_public_tokens.is_empty() {
        let content_low = content.to_ascii_lowercase();
        for token in forbid_public_tokens {
            let trimmed = token.trim();
            if !trimmed.is_empty() && content_low.contains(&trimmed.to_ascii_lowercase()) {
                return PreToolDecision::block(
                    "PRETOOL_INTERNAL_HOST_EXPOSURE",
                    format!(
                        "[birkin pre-tool] Blocked internal infrastructure token (`{trimmed}`) in public/UI file {}. Use role-based product naming instead.",
                        path.display()
                    ),
                );
            }
        }
    }

    PreToolDecision::allow()
}

/// Evaluate a pre-tool-call event deterministically before execution (with explicit OS flag).
pub fn evaluate_pre_tool_call_with_os(
    tool_name: &str,
    args: &Value,
    session_id: Option<&str>,
    state_dir: Option<&Path>,
    forbid_public_tokens: &[String],
    is_macos: bool,
) -> PreToolDecision {
    match tool_name.trim() {
        "terminal" | "bash" | "run_command" => {
            if let Some(cmd) = extract_str(args, &["command", "cmd", "CommandLine"]) {
                check_terminal_command(cmd, session_id, state_dir, is_macos)
            } else {
                PreToolDecision::allow()
            }
        }
        "write_file" | "patch" | "Write" | "Edit" | "MultiEdit" => {
            check_file_edit(args, forbid_public_tokens)
        }
        _ => PreToolDecision::allow(),
    }
}

/// Evaluate a pre-tool-call event deterministically before execution.
pub fn evaluate_pre_tool_call(
    tool_name: &str,
    args: &Value,
    session_id: Option<&str>,
    state_dir: Option<&Path>,
    forbid_public_tokens: &[String],
) -> PreToolDecision {
    evaluate_pre_tool_call_with_os(
        tool_name,
        args,
        session_id,
        state_dir,
        forbid_public_tokens,
        cfg!(target_os = "macos"),
    )
}
