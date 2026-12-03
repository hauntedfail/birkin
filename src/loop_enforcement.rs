//! Fail-closed agent-loop enforcement engine (Layer 2: utils, pure offline).
//!
//! Backed by `lean/BirkinSpec/LoopEnforcementContract.lean`:
//! - Gate A: Block edits in uninitialized Git repos lacking `.birkin/config.yaml`.
//! - Gate B: Block unorchestrated parent edits exceeding inline file/subsystem budgets.
//! - Gate C: Global UI anti-slop (circular status dots, neon gradient buttons, native dialogs).
//! - Gate D: Global backend production floor (prod stubs, zero-timeout HTTP clients).
//! - Gate G: Static policy admission for `loop_enforcement` bounds and Hermes plugin hooks.

use crate::config_utils::load_policy;
use crate::constants::default_hermes_home;
use crate::models::{Finding, LoopEnforcementPolicy, RuntimePolicy, UiPhilosophyPolicy};
use crate::project_models::{find_spec_file, ProjectFinding, ProjectSpec};
use crate::surface_audit::walk_repo_files;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// Machine-checked pre-tool block returned to `pre_tool_guard`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopBlock { pub rule: String, pub message: String }

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LoopEditState {
    #[serde(default)] files: BTreeSet<String>,
    #[serde(default)] subsystems: BTreeSet<String>,
}

const FRONTEND_EXTS: &[&str] = &[".tsx", ".jsx", ".svelte", ".vue", ".html", ".htm", ".ts", ".js"];
const BACKEND_EXTS: &[&str] = &[".rs", ".go", ".py", ".ts", ".js", ".mjs", ".cjs"];
const SELF_EXEMPT_GUARDS: &[&str] = &[
    "src/sensors.rs", "src/surface_audit.rs", "src/loop_enforcement.rs",
    "src/pre_tool_guard.rs", "src/script_guard.rs", "src/gate_audit.rs",
];
const TINY_W: &[&str] = &["w-1.5", "w-2", "w-2.5", "w-3"];
const TINY_H: &[&str] = &["h-1.5", "h-2", "h-2.5", "h-3"];
const TINY_SIZE: &[&str] = &["size-1.5", "size-2", "size-2.5", "size-3"];
const DOT_BG: &[&str] = &[
    "bg-emerald-", "bg-green-", "bg-lime-", "bg-red-", "bg-amber-", "bg-yellow-",
    "bg-cyan-", "bg-sky-", "bg-teal-", "bg-rose-", "bg-blue-",
];
const NEON_FROM: &[&str] = &[
    "from-purple-", "from-indigo-", "from-pink-", "from-fuchsia-",
    "from-violet-", "from-cyan-", "from-emerald-", "from-blue-",
];

fn block(rule: impl Into<String>, message: String) -> LoopBlock { LoopBlock { rule: rule.into(), message } }

fn proj_finding(rule: String, category: &str, file: Option<String>, line: Option<usize>, message: String, remediation: String) -> ProjectFinding {
    ProjectFinding { rule, category: category.into(), severity: "error".into(), file, line, message, remediation, details: BTreeMap::new() }
}

fn policy_finding(rule: &str, message: String, remediation: String, details: BTreeMap<String, Value>) -> Finding {
    Finding { rule: rule.into(), severity: "error".into(), layer: "policy".into(), message, remediation, details }
}

/// Returns lowercase 16-hex-char SHA-256 prefix matching Python `hexdigest()[:16]`.
pub fn sha256_prefix16(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(16);
    for b in &digest[..8] { let _ = write!(&mut out, "{b:02x}"); }
    out
}

/// Walks ancestors from `path` (or its parent if non-existent) looking for `.git`.
pub fn find_git_repo_root(path: &Path) -> Option<PathBuf> {
    let abs = if path.is_absolute() { path.to_path_buf() } else { env::current_dir().ok()?.join(path) };
    let mut cur = if abs.is_dir() { abs } else { abs.parent()?.to_path_buf() };
    loop {
        if cur.join(".git").exists() { return Some(fs::canonicalize(&cur).unwrap_or(cur)); }
        if !cur.pop() { return None; }
    }
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir().map(|c| c.join(path)).unwrap_or_else(|_| path.to_path_buf())
    };
    if let Ok(c) = fs::canonicalize(&abs) { return c; }
    let (mut suffix, mut cur) = (Vec::new(), abs.as_path());
    while !cur.exists() {
        let Some(name) = cur.file_name() else { break };
        suffix.push(name.to_os_string());
        match cur.parent() { Some(p) => cur = p, None => break }
    }
    let mut base = fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
    for part in suffix.into_iter().rev() { base.push(part); }
    base
}

fn rel_posix_best_effort(path: &Path, root: &Path) -> String {
    let norm_p = canonicalize_best_effort(path);
    let norm_r = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let rel = norm_p.strip_prefix(&norm_r).or_else(|_| path.strip_prefix(root)).unwrap_or(path);
    rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/").replace('\\', "/")
}

/// True for Birkin bootstrap, planning, and Markdown documentation paths.
pub fn is_bootstrap_or_plan_path(rel: &str) -> bool {
    let clean = rel.replace('\\', "/");
    let low = clean.trim_start_matches("./").to_ascii_lowercase();
    low.starts_with(".birkin/") || low == ".birkin" || low.starts_with("plans/")
        || low.starts_with("docs/") || low.ends_with(".md")
        || matches!(low.as_str(), "birkin.yaml" | "agents.md" | "claude.md" | "readme.md" | "license" | ".gitignore" | "plan.json")
}

/// True for automated test, mock, fixture, or storybook source paths.
pub fn is_test_source_path(rel: &str) -> bool {
    let clean = rel.replace('\\', "/");
    let low = clean.trim_start_matches("./").to_ascii_lowercase();
    let dirs = ["tests/", "test/", "__tests__/", "__mocks__/", "e2e/", "playwright/", "fixtures/"];
    if dirs.iter().any(|d| low.starts_with(d) || low.contains(&format!("/{d}"))) { return true; }
    let base = low.rsplit('/').next().unwrap_or(low.as_str());
    base == "conftest.py" || (base.starts_with("test_") && base.ends_with(".py"))
        || base.ends_with("_test.go") || base.ends_with("_test.rs")
        || base.contains(".test.") || base.contains(".spec.")
        || base.contains("_spec.") || base.contains(".stories.")
}

/// True when running inside a delegated subagent or non-interactive worker session.
pub fn is_subagent_session(session_id: Option<&str>) -> bool {
    if let Ok(val) = env::var("HERMES_SUBAGENT") {
        if matches!(val.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes") { return true; }
    }
    session_id.is_some_and(|sid| {
        let low = sid.trim().to_ascii_lowercase();
        low.starts_with("subagent") || low.starts_with("sa-") || low.starts_with("deleg_")
            || low.starts_with("cron_") || low.starts_with("kanban_") || low.contains(":subagent:")
    })
}

/// Extracts a normalized production subsystem key, or `None` for bootstrap/plan/doc/test paths.
pub fn production_subsystem(rel: &str) -> Option<String> {
    let clean = rel.replace('\\', "/");
    let clean = clean.trim_start_matches("./");
    if clean.is_empty() || is_bootstrap_or_plan_path(clean) || is_test_source_path(clean) { return None; }
    let segs: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() <= 1 { return Some("root".to_string()); }
    const CONTAINERS: &[&str] = &["src", "app", "apps", "packages", "services", "crates", "cmd", "internal", "pkg", "lib"];
    let seg0 = segs[0].to_ascii_lowercase();
    if segs.len() >= 3 && CONTAINERS.contains(&seg0.as_str()) {
        return Some(format!("{seg0}/{}", segs[1].to_ascii_lowercase()));
    }
    Some(seg0)
}

/// Gate A: Block production edits inside Git repositories lacking a Birkin specification.
pub fn check_uninitialized_repo_edit(path: &Path, policy: &LoopEnforcementPolicy) -> Option<LoopBlock> {
    if !policy.enforce_loop_gates || !policy.require_birkin_spec_on_edit { return None; }
    let git_root = find_git_repo_root(path)?;
    if find_spec_file(&git_root).is_some() { return None; }
    let rel = rel_posix_best_effort(path, &git_root);
    if is_bootstrap_or_plan_path(&rel) { return None; }
    Some(block(
        "PRETOOL_UNINITIALIZED_BIRKIN_REPO",
        format!("[birkin pre-tool] Blocked edit to `{rel}` in uninitialized Git repository `{}`. Run `birkin init` or create `.birkin/config.yaml` before editing production files.", git_root.display()),
    ))
}

fn normalized_session_id(session_id: Option<&str>) -> &str {
    session_id.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("default")
}

fn has_orchestration_evidence(git_root: &Path, sid: &str, state_dir: Option<&Path>) -> bool {
    if let Some(dir) = state_dir {
        let marker = dir.join(format!("birkin-loop-orch-{}.json", sha256_prefix16(sid)));
        if fs::read_to_string(&marker).ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| v.get("delegated").and_then(Value::as_bool)) == Some(true)
        {
            return true;
        }
    }
    if git_root.join("plan.json").is_file() { return true; }
    if let Ok(entries) = fs::read_dir(git_root.join("plans")) {
        if entries.filter_map(Result::ok).any(|e| e.path().is_dir() && e.path().join("plan.json").is_file()) {
            return true;
        }
    }
    fs::read_to_string(git_root.join(".birkin").join("ledger").join("receipts.jsonl"))
        .map(|raw| raw.contains("\"plan-verify\"") || raw.contains("\"unit-admit\""))
        .unwrap_or(false)
}

/// Gate B: Block unorchestrated parent edits exceeding inline file or subsystem budgets.
pub fn check_orchestration_gate(
    path: &Path, session_id: Option<&str>, state_dir: Option<&Path>, policy: &LoopEnforcementPolicy,
) -> Option<LoopBlock> {
    if !policy.enforce_loop_gates || !policy.enforce_orchestration_gate || is_subagent_session(session_id) {
        return None;
    }
    let git_root = find_git_repo_root(path)?;
    let rel = rel_posix_best_effort(path, &git_root);
    if is_bootstrap_or_plan_path(&rel) || is_test_source_path(&rel) { return None; }
    let sid = normalized_session_id(session_id);
    if has_orchestration_evidence(&git_root, sid, state_dir) { return None; }

    let state_path = state_dir.map(|dir| {
        let key = format!("{sid}\n{}", git_root.to_string_lossy());
        dir.join(format!("birkin-loop-state-{}.json", sha256_prefix16(&key)))
    });
    let mut state = state_path.as_ref()
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|raw| serde_json::from_str::<LoopEditState>(&raw).ok())
        .unwrap_or_default();

    let (mut next_files, mut next_subs) = (state.files.clone(), state.subsystems.clone());
    next_files.insert(rel.clone());
    if let Some(sub) = production_subsystem(&rel) { next_subs.insert(sub); }

    let (files_after, subs_after) = (next_files.len(), next_subs.len());
    if files_after > policy.max_inline_edit_files as usize || subs_after >= policy.max_inline_subsystems as usize {
        return Some(block(
            "PRETOOL_ORCHESTRATION_REQUIRED",
            format!(
                "[birkin pre-tool] Blocked unorchestrated parent edit to `{rel}` ({files_after} production file(s), {subs_after} subsystem(s); inline limits: max {} file(s), <{} subsystem(s)). Author a `fly-face` plan (`plans/<slug>/plan.json`) and dispatch bounded workers (`delegate_task` / `two-hand`).",
                policy.max_inline_edit_files, policy.max_inline_subsystems
            ),
        ));
    }

    state.files = next_files;
    state.subsystems = next_subs;
    if let Some(sp) = state_path {
        if let Some(parent) = sp.parent() { let _ = fs::create_dir_all(parent); }
        if let Ok(serialized) = serde_json::to_string_pretty(&state) { let _ = fs::write(&sp, serialized); }
    }
    None
}

fn is_frontend_path(rel: &str) -> bool {
    let low = rel.replace('\\', "/").to_ascii_lowercase();
    !low.ends_with(".d.ts") && FRONTEND_EXTS.iter().any(|ext| low.ends_with(ext))
}

fn is_backend_path(rel: &str) -> bool {
    let low = rel.replace('\\', "/").to_ascii_lowercase();
    !low.ends_with(".d.ts") && BACKEND_EXTS.iter().any(|ext| low.ends_with(ext))
}

fn is_self_exempt_guard(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    let t = norm.trim_start_matches("./");
    SELF_EXEMPT_GUARDS.iter().any(|g| t == *g || t.ends_with(&format!("/{g}")))
}

fn class_tokens(line: &str) -> Vec<&str> {
    line.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '{' | '}' | '(' | ')' | ',' | ';'))
        .filter(|t| !t.is_empty())
        .map(|t| t.rsplit(':').next().unwrap_or(t))
        .collect()
}

fn line_has_circle_status_dot(line: &str) -> bool {
    let toks = class_tokens(line);
    if !toks.contains(&"rounded-full") { return false; }
    let tiny_wh = toks.iter().any(|t| TINY_W.contains(t)) && toks.iter().any(|t| TINY_H.contains(t));
    if tiny_wh || toks.iter().any(|t| TINY_SIZE.contains(t)) { return true; }
    toks.iter().any(|t| *t == "animate-ping" || *t == "animate-pulse")
        && toks.iter().any(|t| DOT_BG.iter().any(|p| t.starts_with(p)))
}

fn line_has_neon_gradient_tokens(line: &str) -> bool {
    let toks = class_tokens(line);
    toks.iter().any(|t| t.starts_with("bg-gradient-to-"))
        && toks.iter().any(|t| NEON_FROM.iter().any(|p| t.starts_with(p)))
        && toks.iter().any(|t| t.starts_with("to-"))
}

fn sanitize_js_line(line: &str, in_block: &mut bool, in_html: &mut bool, mask_strings: bool) -> String {
    let c: Vec<char> = line.chars().collect();
    let (mut out, mut i, mut quote) = (String::with_capacity(line.len()), 0usize, None::<char>);
    while i < c.len() {
        if *in_block {
            if i + 1 < c.len() && c[i] == '*' && c[i + 1] == '/' { *in_block = false; out.push_str("  "); i += 2; }
            else { out.push(' '); i += 1; }
        } else if *in_html {
            if i + 2 < c.len() && c[i] == '-' && c[i + 1] == '-' && c[i + 2] == '>' { *in_html = false; out.push_str("   "); i += 3; }
            else { out.push(' '); i += 1; }
        } else if let Some(q) = quote {
            if c[i] == '\\' && i + 1 < c.len() { out.push_str("  "); i += 2; }
            else if c[i] == q { quote = None; out.push(q); i += 1; }
            else { out.push(' '); i += 1; }
        } else if !mask_strings && i + 3 < c.len() && c[i] == '<' && c[i + 1] == '!' && c[i + 2] == '-' && c[i + 3] == '-' {
            *in_html = true; out.push_str("    "); i += 4;
        } else if mask_strings && i + 1 < c.len() && c[i] == '/' && c[i + 1] == '/' { break; }
        else if i + 1 < c.len() && c[i] == '/' && c[i + 1] == '*' { *in_block = true; out.push_str("  "); i += 2; }
        else if mask_strings && (c[i] == '"' || c[i] == '\'') { quote = Some(c[i]); out.push(c[i]); i += 1; }
        else { out.push(c[i]); i += 1; }
    }
    out
}

fn find_native_dialog_call(sanitized: &str, qual_re: &Regex, bare_re: &Regex) -> Option<String> {
    if let Some(m) = qual_re.find(sanitized) { return Some(m.as_str().trim().to_string()); }
    for m in bare_re.find_iter(sanitized) {
        let prefix = sanitized[..m.start()].trim_end();
        if prefix.ends_with('.') || prefix.ends_with('$') { continue; }
        let prev = prefix.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or("");
        if !matches!(prev, "function" | "get" | "set") { return Some(m.as_str().trim().to_string()); }
    }
    None
}

fn scan_ui_anti_slop_content(
    rel: &str, content: &str, ui_policy: &UiPhilosophyPolicy, include_native: bool, pretool: bool,
) -> Vec<(String, usize, String, String)> {
    let mut hits = Vec::new();
    if !ui_policy.enforce_global_ui_philosophy || !is_frontend_path(rel) || is_test_source_path(rel) { return hits; }
    let btn_re = Regex::new(r#"(?:<button\b|role\s*=\s*["']button["'])"#).unwrap();
    let qual_re = Regex::new(r"\b(?:window|globalThis|self)\s*\.\s*(?:confirm|alert|prompt)\s*\(").unwrap();
    let bare_re = Regex::new(r"\b(?:confirm|alert|prompt)\s*\(").unwrap();
    let low = rel.to_ascii_lowercase();
    let mask_strings = !(low.ends_with(".html") || low.ends_with(".htm") || low.ends_with(".vue"));
    let (mut in_block, mut in_html, mut in_btn) = (false, false, false);

    for (idx, line) in content.lines().enumerate() {
        let (t, ln) = (line.trim(), idx + 1);
        let is_comment = t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') || t.starts_with("<!--");
        if ui_policy.forbid_ai_slop_ui && !is_comment {
            if line_has_circle_status_dot(line) {
                let rule = if pretool { "PRETOOL_UI_SLOP_CIRCLE_INDICATOR" } else { "UI_GLOBAL_SLOP_CIRCLE_INDICATOR" };
                hits.push((rule.into(), ln, format!("Circular status indicator dot detected in {rel}:{ln}."),
                    "Replace tiny rounded-full status dots with explicit typography, badges, or structured status labels.".into()));
            }
            if btn_re.is_match(line) { in_btn = true; }
            if in_btn && line_has_neon_gradient_tokens(line) {
                let rule = if pretool { "PRETOOL_UI_SLOP_GRADIENT_BUTTON" } else { "UI_GLOBAL_SLOP_GRADIENT_BUTTON" };
                hits.push((rule.into(), ln, format!("Neon gradient button detected in {rel}:{ln}."),
                    "Use flat design-system surface/accent tokens instead of neon bg-gradient-to-* buttons.".into()));
            }
            if in_btn && line.contains('>') { in_btn = false; }
        }
        if include_native && ui_policy.forbid_native_dialogs {
            let san = sanitize_js_line(line, &mut in_block, &mut in_html, mask_strings);
            if let Some(call) = find_native_dialog_call(&san, &qual_re, &bare_re) {
                let rule = if pretool { "PRETOOL_UI_NATIVE_DIALOG" } else { "UI_NATIVE_BROWSER_DIALOG" };
                hits.push((rule.into(), ln, format!("Forbidden native browser dialog `{call}` in {rel}:{ln}."),
                    "Replace confirm/alert/prompt with an in-app confirmation modal or inline state component.".into()));
            }
        }
    }
    hits
}

/// Gate C (pre-tool): Check frontend file edit against global UI anti-slop & native dialog rules.
pub fn check_global_ui_anti_slop_edit(path: &Path, content: &str, ui_policy: &UiPhilosophyPolicy) -> Option<LoopBlock> {
    let rel = path.to_string_lossy().replace('\\', "/");
    scan_ui_anti_slop_content(&rel, content, ui_policy, true, true)
        .into_iter().next().map(|(r, _, m, rem)| block(r, format!("[birkin pre-tool] {m} {rem}")))
}

/// Gate C (repo audit): Scan non-test frontend files for global UI anti-slop violations.
pub fn audit_global_ui_anti_slop_repo(repo_root: &Path, spec: &ProjectSpec, ui_policy: &UiPhilosophyPolicy) -> Vec<ProjectFinding> {
    if !ui_policy.enforce_global_ui_philosophy || !ui_policy.forbid_ai_slop_ui { return Vec::new(); }
    let mut findings = Vec::new();
    for (path, rel) in walk_repo_files(repo_root, &spec.project.exclude_globs) {
        if !is_frontend_path(&rel) || is_test_source_path(&rel) { continue; }
        let Ok(raw) = fs::read_to_string(&path) else { continue };
        for (r, ln, m, rem) in scan_ui_anti_slop_content(&rel, &raw, ui_policy, false, false) {
            findings.push(proj_finding(r, "invariant", Some(rel.clone()), Some(ln), m, rem));
        }
    }
    findings
}

fn scan_backend_floor_content(
    rel: &str, content: &str, loop_policy: &LoopEnforcementPolicy, pretool: bool,
) -> Vec<(String, usize, String, String)> {
    let mut hits = Vec::new();
    if !loop_policy.enforce_loop_gates || !loop_policy.enforce_global_backend_floor
        || !is_backend_path(rel) || is_test_source_path(rel) || is_self_exempt_guard(rel)
    {
        return hits;
    }
    let low = rel.to_ascii_lowercase();
    let (is_rs, is_go, is_py) = (low.ends_with(".rs"), low.ends_with(".go"), low.ends_with(".py"));
    let is_js = low.ends_with(".ts") || low.ends_with(".js") || low.ends_with(".mjs") || low.ends_with(".cjs");

    let rs_stub = Regex::new(r"\b(?:todo|unimplemented)!\s*\(").unwrap();
    let py_stub = Regex::new(r"\braise\s+NotImplementedError\b").unwrap();
    let go_stub = Regex::new(r#"\bpanic\s*\(\s*"(?i:todo|not implemented|unimplemented|stub)"#).unwrap();
    let js_stub = Regex::new(r#"\bthrow\s+new\s+Error\s*\(\s*['"](?i:todo|not implemented|unimplemented|stub)"#).unwrap();
    let go_http = Regex::new(r"(?:\bhttp\.(?:Get|Post|PostForm|Head)\s*\(|&\s*http\.Client\s*\{\s*\})").unwrap();
    let py_req = Regex::new(r"\brequests\.(?:get|post|put|patch|delete|head|request)\s*\([^)]*\)").unwrap();
    let timeout_kw = Regex::new(r"\btimeout\s*=").unwrap();
    let cfg_test = Regex::new(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]").unwrap();

    for (idx, line) in content.lines().enumerate() {
        if is_rs && cfg_test.is_match(line) { break; }
        let t = line.trim();
        if t.is_empty() || t.starts_with("//") || t.starts_with('#') || t.starts_with('*') || t.starts_with("/*") { continue; }
        let ln = idx + 1;
        if (is_rs && rs_stub.is_match(line)) || (is_py && py_stub.is_match(line))
            || (is_go && go_stub.is_match(line)) || (is_js && js_stub.is_match(line))
        {
            let rule = if pretool { "PRETOOL_BACKEND_PROD_STUB" } else { "BACKEND_PROD_STUB" };
            hits.push((rule.into(), ln, format!("Production stub / unimplemented placeholder found in {rel}:{ln}."),
                "Implement real production behavior or return a typed domain error instead of shipping stubs.".into()));
        }
        if (is_go && go_http.is_match(line)) || (is_py && py_req.find_iter(line).any(|m| !timeout_kw.is_match(m.as_str()))) {
            let rule = if pretool { "PRETOOL_BACKEND_HTTP_NO_TIMEOUT" } else { "BACKEND_HTTP_NO_TIMEOUT" };
            hits.push((rule.into(), ln, format!("HTTP client call without explicit timeout in {rel}:{ln}."),
                "Configure an explicit bounded timeout (e.g. `timeout=...` in Python requests or `&http.Client{Timeout: ...}` in Go).".into()));
        }
    }
    hits
}

/// Gate D (pre-tool): Check backend file edit against global production-floor guards.
pub fn check_global_backend_floor_edit(path: &Path, content: &str, loop_policy: &LoopEnforcementPolicy) -> Option<LoopBlock> {
    let rel = path.to_string_lossy().replace('\\', "/");
    scan_backend_floor_content(&rel, content, loop_policy, true)
        .into_iter().next().map(|(r, _, m, rem)| block(r, format!("[birkin pre-tool] {m} {rem}")))
}

/// Gate D (repo audit): Scan production backend files for stubs and zero-timeout HTTP calls.
pub fn audit_global_backend_floor_repo(repo_root: &Path, spec: &ProjectSpec, loop_policy: &LoopEnforcementPolicy) -> Vec<ProjectFinding> {
    if !loop_policy.enforce_loop_gates || !loop_policy.enforce_global_backend_floor { return Vec::new(); }
    let mut findings = Vec::new();
    for (path, rel) in walk_repo_files(repo_root, &spec.project.exclude_globs) {
        if !is_backend_path(&rel) || is_test_source_path(&rel) || is_self_exempt_guard(&rel) { continue; }
        let Ok(raw) = fs::read_to_string(&path) else { continue };
        for (r, ln, m, rem) in scan_backend_floor_content(&rel, &raw, loop_policy, false) {
            findings.push(proj_finding(r, "invariant", Some(rel.clone()), Some(ln), m, rem));
        }
    }
    findings
}

/// Gate E: Runs Gates A -> B -> C -> D in order and returns the first pre-tool block.
pub fn evaluate_loop_file_edit_guards(
    path: &Path, content: &str, session_id: Option<&str>, state_dir: Option<&Path>, policy: &RuntimePolicy,
) -> Option<LoopBlock> {
    check_uninitialized_repo_edit(path, &policy.loop_enforcement)
        .or_else(|| check_orchestration_gate(path, session_id, state_dir, &policy.loop_enforcement))
        .or_else(|| check_global_ui_anti_slop_edit(path, content, &policy.ui_philosophy))
        .or_else(|| check_global_backend_floor_edit(path, content, &policy.loop_enforcement))
}

/// Gate F helper: Loads global `birkin-policy.yaml` (override -> `BIRKIN_POLICY_PATH` -> default).
pub fn load_global_policy_or_default(policy_override: Option<&Path>) -> RuntimePolicy {
    let policy_path = policy_override.map(Path::to_path_buf)
        .or_else(|| env::var("BIRKIN_POLICY_PATH").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).map(PathBuf::from))
        .unwrap_or_else(|| default_hermes_home().join("birkin-policy.yaml"));
    if policy_path.is_file() { load_policy(&policy_path).unwrap_or_default() } else { RuntimePolicy::default() }
}

/// Gate F: Audits unspecced Git repository files against missing-spec, UI, and backend gates.
pub fn audit_unspecced_repo_files(repo_root: &Path, files: Option<&[PathBuf]>, policy: &RuntimePolicy) -> Vec<ProjectFinding> {
    if !policy.loop_enforcement.enforce_loop_gates { return Vec::new(); }
    let root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let targets: Vec<(PathBuf, String)> = match files {
        Some(paths) => paths.iter().filter(|p| p.is_file()).map(|p| (p.clone(), rel_posix_best_effort(p, &root))).collect(),
        None => walk_repo_files(&root, &ProjectSpec::default().project.exclude_globs),
    };
    let mut findings = Vec::new();
    let has_non_bootstrap = targets.iter().any(|(_, rel)| !is_bootstrap_or_plan_path(rel));
    if policy.loop_enforcement.require_birkin_spec_on_edit && find_spec_file(&root).is_none() && has_non_bootstrap {
        findings.push(proj_finding(
            "UNINITIALIZED_BIRKIN_REPO".into(), "orientation", Some(".birkin/config.yaml".into()), None,
            format!("Git repository `{}` has no Birkin specification (.birkin/config.yaml or birkin.yaml).", root.display()),
            "Run `birkin init` to create `.birkin/config.yaml` and register repository invariants.".into(),
        ));
    }
    for (path, rel) in &targets {
        let Ok(raw) = fs::read_to_string(path) else { continue };
        for (r, ln, m, rem) in scan_ui_anti_slop_content(rel, &raw, &policy.ui_philosophy, true, false) {
            findings.push(proj_finding(r, "invariant", Some(rel.clone()), Some(ln), m, rem));
        }
        for (r, ln, m, rem) in scan_backend_floor_content(rel, &raw, &policy.loop_enforcement, false) {
            findings.push(proj_finding(r, "invariant", Some(rel.clone()), Some(ln), m, rem));
        }
    }
    findings
}

fn read_plugin_provides_hooks(plugin_yaml: &Path) -> Option<HashSet<String>> {
    let raw = fs::read_to_string(plugin_yaml).ok()?;
    let doc: serde_yaml::Value = serde_yaml::from_str(&raw).ok()?;
    let seq = doc.as_mapping()?.get(serde_yaml::Value::String("provides_hooks".into()))?.as_sequence()?;
    Some(seq.iter().filter_map(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect())
}

/// Gate G (Layer 1H): Static admission check mirroring `BirkinSpec.loopEnforcementPolicyAdmitted`.
pub fn check_loop_enforcement_static(policy: &LoopEnforcementPolicy, plugins_dir: Option<&Path>) -> Vec<Finding> {
    if !policy.enforce_loop_gates { return Vec::new(); }
    let mut findings = Vec::new();
    if policy.max_inline_edit_files < 1 {
        let d = BTreeMap::from([("configured".into(), json!(policy.max_inline_edit_files)), ("min".into(), json!(1))]);
        findings.push(policy_finding("POLICY_LOOP_MAX_FILES_INVALID",
            format!("`loop_enforcement.max_inline_edit_files` ({}) must be >= 1.", policy.max_inline_edit_files),
            "Set `loop_enforcement.max_inline_edit_files` to at least 1 (recommended: 3) in birkin-policy.yaml.".into(), d));
    }
    if policy.max_inline_subsystems < 2 {
        let d = BTreeMap::from([("configured".into(), json!(policy.max_inline_subsystems)), ("min".into(), json!(2))]);
        findings.push(policy_finding("POLICY_LOOP_MAX_SUBSYSTEMS_INVALID",
            format!("`loop_enforcement.max_inline_subsystems` ({}) must be >= 2.", policy.max_inline_subsystems),
            "Set `loop_enforcement.max_inline_subsystems` to at least 2 in birkin-policy.yaml.".into(), d));
    }
    if policy.require_plugin_loop_hooks {
        if let Some(dir) = plugins_dir {
            let plugin_yaml = dir.join("birkin").join("plugin.yaml");
            let mut missing = Vec::new();
            match read_plugin_provides_hooks(&plugin_yaml) {
                None => missing.push("birkin/plugin.yaml missing or unreadable".to_string()),
                Some(hooks) => for req in ["pre_tool_call", "post_tool_call", "pre_verify"] {
                    if !hooks.contains(req) { missing.push(req.to_string()); }
                },
            }
            if !missing.is_empty() {
                let d = BTreeMap::from([
                    ("plugin_yaml".into(), json!(plugin_yaml.to_string_lossy().into_owned())),
                    ("missing_hooks".into(), json!(missing)),
                ]);
                findings.push(policy_finding("POLICY_LOOP_PLUGIN_HOOK_MISSING",
                    format!("Birkin Hermes plugin loop hooks incomplete: {}.", missing.join(", ")),
                    "Run `birkin install-hooks --target hermes` so plugins/birkin/plugin.yaml declares pre_tool_call, post_tool_call, and pre_verify.".into(), d));
            }
        }
    }
    findings
}
