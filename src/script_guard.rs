//! Fail-closed static hygiene guard for Windows PowerShell scripts and inline delivery commands.
//!
//! Pure offline utility module (Layer 2: utils; depends only on std + regex).
//! Blocks known operational hazards before file edits or shell execution:
//! 1. Non-ASCII bytes in `.ps1` files (CP932 parse breakage on Japanese Windows PS 5.1).
//! 2. Debug dry-run / `-Apply` gating banners shipped in release `.ps1` files.
//! 3. Unbounded `Add-WindowsCapability -Online` calls without an explicit timeout guard.
//! 4. Unguarded `Set-ItemProperty` / `New-ItemProperty` writes to Win11 24H2-26H2 OS-protected
//!    keys (`Policies\Microsoft\Dsh`, `AllowNewsAndInterests`, `TaskbarDa`).
//! 5. Crammed multi-statement inline PowerShell one-liners chaining unguarded mutating cmdlets.

use regex::Regex;
use std::path::Path;

/// Machine-checked hygiene violation returned before tool execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptHygieneViolation {
    pub rule: &'static str,
    pub message: String,
}

/// Deterministic boolean evaluation mirroring `BirkinSpec.ScriptHygieneInput`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptHygieneSummary {
    pub ascii_clean: bool,
    pub no_debug_dryrun_gate: bool,
    pub bounded_capabilities: bool,
    pub protected_reg_guarded: bool,
    pub no_crammed_unguarded_oneliner: bool,
}

impl ScriptHygieneSummary {
    pub fn admitted(&self) -> bool {
        self.ascii_clean
            && self.no_debug_dryrun_gate
            && self.bounded_capabilities
            && self.protected_reg_guarded
            && self.no_crammed_unguarded_oneliner
    }
}

fn is_test_path(path: &Path) -> bool {
    let norm = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    norm.contains("/tests/")
        || norm.starts_with("tests/")
        || norm.contains("/test/")
        || norm.ends_with(".tests.ps1")
        || norm
            .rsplit('/')
            .next()
            .is_some_and(|name| name.starts_with("test_") || name.starts_with("test-"))
}

fn split_top_level_semicolons(line: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_escape = false;

    for (idx, ch) in line.char_indices() {
        if prev_escape {
            prev_escape = false;
            continue;
        }
        if in_double && (ch == '`' || ch == '\\') {
            prev_escape = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if in_single || in_double {
            continue;
        }
        match ch {
            '{' => brace_depth += 1,
            '}' => brace_depth = brace_depth.saturating_sub(1),
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.saturating_sub(1),
            ';' if brace_depth == 0 && paren_depth == 0 => {
                parts.push(&line[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&line[start..]);
    parts
}

fn segment_is_try_guarded(seg_low: &str) -> bool {
    let try_re = Regex::new(r"\btry\s*\{").unwrap();
    let catch_re = Regex::new(r"\}\s*catch\b").unwrap();
    try_re.is_match(seg_low) && catch_re.is_match(seg_low)
}

fn line_has_protected_reg_write(seg_low: &str) -> bool {
    let write_re = Regex::new(r"\b(set-itemproperty|new-itemproperty)\b").unwrap();
    if !write_re.is_match(seg_low) {
        return false;
    }
    seg_low.contains("policies\\microsoft\\dsh")
        || seg_low.contains("policies\\\\microsoft\\\\dsh")
        || seg_low.contains("allownewsandinterests")
        || seg_low.contains("taskbarda")
}

fn has_unguarded_protected_reg_write(text: &str) -> bool {
    let try_open_re = Regex::new(r"\btry\s*\{").unwrap();
    let mut try_stack: Vec<usize> = Vec::new();
    let mut brace_depth = 0usize;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let low_line = raw_line.to_ascii_lowercase();
        let in_enclosing_try = !try_stack.is_empty();

        for seg in split_top_level_semicolons(&low_line) {
            if line_has_protected_reg_write(seg) && !in_enclosing_try && !segment_is_try_guarded(seg)
            {
                return true;
            }
        }

        // Track multiline `try { ... }` brace scope for structured `.ps1` files.
        let opens = raw_line.matches('{').count();
        let closes = raw_line.matches('}').count();
        if try_open_re.is_match(&low_line) && !segment_is_try_guarded(&low_line) {
            try_stack.push(brace_depth);
        }
        brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
        while let Some(&entry_depth) = try_stack.last() {
            if brace_depth <= entry_depth {
                try_stack.pop();
            } else {
                break;
            }
        }
    }
    false
}

fn has_unbounded_windows_capability(text: &str) -> bool {
    let cap_re = Regex::new(r"(?i)\badd-windowscapability\b[^\n]*-online\b").unwrap();
    if !cap_re.is_match(text) {
        return false;
    }
    let low = text.to_ascii_lowercase();
    !(low.contains("wait-job") && low.contains("-timeout"))
}

fn has_debug_dryrun_gate(text: &str) -> bool {
    let re = Regex::new(
        r"(?i)(re-run\s+with\s+-apply|pass\s+-apply\s+to\s+(execute|apply)|\[dry-run\]|dry-run\s+mode:\s+pass\s+-apply)",
    )
    .unwrap();
    re.is_match(text)
}

fn candidate_is_crammed_ps(candidate: &str, mutating_re: &Regex) -> bool {
    let segments: Vec<&str> = split_top_level_semicolons(candidate)
        .into_iter()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segments.len() < 5 {
        return false;
    }
    let mut mutating_count = 0usize;
    let mut unguarded_mutating = false;
    for seg in segments {
        let low = seg.to_ascii_lowercase();
        if mutating_re.is_match(&low) {
            mutating_count += 1;
            if !segment_is_try_guarded(&low) {
                unguarded_mutating = true;
            }
        }
    }
    mutating_count >= 2 && unguarded_mutating
}

fn has_crammed_unguarded_ps_oneliner(text: &str) -> bool {
    let mutating_re = Regex::new(
        r"\b(set-itemproperty|new-itemproperty|remove-itemproperty|set-service|stop-service|disable-scheduledtask|add-windowscapability|set-netconnectionprofile|icacls(?:\.exe)?)\b",
    )
    .unwrap();
    let quoted_re = Regex::new(r#""([^"\n]{80,})""#).unwrap();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        if candidate_is_crammed_ps(trimmed, &mutating_re) {
            return true;
        }
        for caps in quoted_re.captures_iter(trimmed) {
            if let Some(inner) = caps.get(1) {
                if candidate_is_crammed_ps(inner.as_str(), &mutating_re) {
                    return true;
                }
            }
        }
    }
    false
}

fn extract_markdown_powershell_blocks(text: &str) -> String {
    let mut out = String::new();
    let mut in_ps = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("```") {
            if in_ps {
                in_ps = false;
                out.push('\n');
            } else {
                let lang = t.trim_start_matches('`').trim().to_ascii_lowercase();
                if matches!(lang.as_str(), "powershell" | "ps1" | "pwsh") {
                    in_ps = true;
                }
            }
            continue;
        }
        if in_ps {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn is_git_metadata_or_search_cmd(cmd: &str) -> bool {
    let trimmed = cmd.trim_start();
    let first_line = trimmed.lines().next().unwrap_or("").trim();
    let low = first_line.to_ascii_lowercase();
    low.starts_with("git commit ")
        || low.starts_with("git -c ") && low.contains(" commit ")
        || low.starts_with("git log")
        || low.starts_with("git diff")
        || low.starts_with("gh pr create")
        || low.starts_with("gh pr edit")
        || low.starts_with("rg ")
        || low.starts_with("grep ")
}

/// Evaluate a `.ps1` or script-delivery file edit before execution.
pub fn check_script_file_hygiene(path: &Path, resulting: &str) -> Option<ScriptHygieneViolation> {
    if is_test_path(path) {
        return None;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if ext == "ps1" {
        if let Some((idx, byte)) = resulting.bytes().enumerate().find(|(_, b)| *b >= 0x80) {
            return Some(ScriptHygieneViolation {
                rule: "PRETOOL_PS1_NON_ASCII",
                message: format!(
                    "[birkin pre-tool] Blocked non-ASCII byte 0x{byte:02x} at offset {idx} in {}. Windows PowerShell 5.1 parses BOM-less UTF-8 as CP932; keep `.ps1` files strictly pure ASCII.",
                    path.display()
                ),
            });
        }
        if has_debug_dryrun_gate(resulting) {
            return Some(ScriptHygieneViolation {
                rule: "PRETOOL_PS1_DEBUG_DRYRUN_GATE",
                message: format!(
                    "[birkin pre-tool] Blocked debug dry-run/`-Apply` gate scaffolding in release script {}. Execute directly and prove behavior in tests before handoff.",
                    path.display()
                ),
            });
        }
    }

    let scan_target: String = match ext.as_str() {
        "ps1" | "py" | "sh" => resulting.to_string(),
        "md" => extract_markdown_powershell_blocks(resulting),
        _ => return None,
    };
    if scan_target.trim().is_empty() {
        return None;
    }

    if has_unbounded_windows_capability(&scan_target) {
        return Some(ScriptHygieneViolation {
            rule: "PRETOOL_PS1_UNBOUNDED_CAPABILITY",
            message: format!(
                "[birkin pre-tool] Blocked unbounded `Add-WindowsCapability -Online` in {}. Wrap Windows capability installs in `Start-Job` + `Wait-Job -Timeout <seconds>` and run them after core bootstrap.",
                path.display()
            ),
        });
    }
    if has_unguarded_protected_reg_write(&scan_target) {
        return Some(ScriptHygieneViolation {
            rule: "PRETOOL_PS1_UNGUARDED_PROTECTED_REG",
            message: format!(
                "[birkin pre-tool] Blocked unguarded registry write to OS-protected key (`Dsh`/`AllowNewsAndInterests`/`TaskbarDa`) in {}. Wrap in `try {{ ... }} catch` or skip programmatic writes when UCPD-protected.",
                path.display()
            ),
        });
    }
    if has_crammed_unguarded_ps_oneliner(&scan_target) {
        return Some(ScriptHygieneViolation {
            rule: "PRETOOL_AD_HOC_CRAMMED_ONELINER",
            message: format!(
                "[birkin pre-tool] Blocked crammed multi-statement PowerShell one-liner with unguarded mutating cmdlets in {}. Ship a structured, error-handled script instead of chaining raw mutating calls inline.",
                path.display()
            ),
        });
    }

    None
}

/// Evaluate a shell/terminal command before execution for inline PowerShell hazards.
pub fn check_terminal_script_hygiene(cmd: &str) -> Option<ScriptHygieneViolation> {
    if is_git_metadata_or_search_cmd(cmd) {
        return None;
    }
    if has_unbounded_windows_capability(cmd) {
        return Some(ScriptHygieneViolation {
            rule: "PRETOOL_PS1_UNBOUNDED_CAPABILITY",
            message: "[birkin pre-tool] Blocked unbounded `Add-WindowsCapability -Online` in terminal command. Wrap capability installs in `Start-Job` + `Wait-Job -Timeout <seconds>`.".into(),
        });
    }
    if has_unguarded_protected_reg_write(cmd) {
        return Some(ScriptHygieneViolation {
            rule: "PRETOOL_PS1_UNGUARDED_PROTECTED_REG",
            message: "[birkin pre-tool] Blocked unguarded registry write to OS-protected Windows key (`Dsh`/`AllowNewsAndInterests`/`TaskbarDa`) in terminal command. Wrap in `try { ... } catch`.".into(),
        });
    }
    if has_crammed_unguarded_ps_oneliner(cmd) {
        return Some(ScriptHygieneViolation {
            rule: "PRETOOL_AD_HOC_CRAMMED_ONELINER",
            message: "[birkin pre-tool] Blocked crammed multi-statement PowerShell one-liner with unguarded mutating cmdlets in terminal command. Use a structured, error-handled script instead.".into(),
        });
    }
    None
}

/// Compute summary flags aligned with `BirkinSpec.scriptHygieneAdmitted`.
pub fn evaluate_script_hygiene_summary(path: &Path, text: &str) -> ScriptHygieneSummary {
    let is_ps1 = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("ps1"));
    ScriptHygieneSummary {
        ascii_clean: !is_ps1 || text.bytes().all(|b| b < 0x80),
        no_debug_dryrun_gate: !is_ps1 || !has_debug_dryrun_gate(text),
        bounded_capabilities: !has_unbounded_windows_capability(text),
        protected_reg_guarded: !has_unguarded_protected_reg_write(text),
        no_crammed_unguarded_oneliner: !has_crammed_unguarded_ps_oneliner(text),
    }
}
