//! Native Rust mutation-testing (falsification) engine (`birkin falsify`).
//!
//! Proves that declared verification commands and proofs are non-vacuous by injecting
//! concrete single-point mutations into an isolated temporary workspace copy (never touching
//! the live repository tree) and asserting that verification fails (kills every mutant).

use crate::constants::{EXIT_PASS, EXIT_STATIC, EXIT_TOOL_ERROR};
use crate::project_models::{ProjectFinding, ProjectSpec};
use crate::proof_models::FalsifyTargetSpec;
use crate::prove_audit::{run_lean_process, ProcResult};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use tempfile::TempDir;

const SYMLINK_HEAVY_DIRS: &[&str] = &[
    "node_modules",
    ".lake",
    "target",
    ".venv",
    "venv",
    ".next",
    "__pycache__",
];

#[derive(Debug, Clone, Serialize)]
pub struct MutantResult {
    pub id: String,
    pub file: String,
    pub find: String,
    pub replace: String,
    pub verify_cmd: String,
    pub status: String,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
pub struct FalsifyOutcome {
    pub exit_code: i32,
    pub baseline_passed: bool,
    pub baseline_cmd: String,
    pub total: usize,
    pub killed: usize,
    pub survived: usize,
    pub kill_rate_pct: u32,
    pub min_kill_rate_pct: u32,
    pub mutants: Vec<MutantResult>,
    pub findings: Vec<ProjectFinding>,
    pub duration_ms: u128,
}

fn copy_workspace_isolated(src_root: &Path, dst_root: &Path) -> Result<(), String> {
    fn walk(src: &Path, dst: &Path, depth: usize) -> Result<(), String> {
        fs::create_dir_all(dst)
            .map_err(|e| format!("Failed creating {}: {e}", dst.display()))?;
        let entries = fs::read_dir(src)
            .map_err(|e| format!("Failed reading {}: {e}", src.display()))?;
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str == ".git" {
                continue;
            }
            let src_path = entry.path();
            let dst_path = dst.join(&name);
            let meta = fs::symlink_metadata(&src_path)
                .map_err(|e| format!("Failed stating {}: {e}", src_path.display()))?;
            let ft = meta.file_type();
            if ft.is_symlink() {
                #[cfg(unix)]
                {
                    let target = fs::read_link(&src_path)
                        .map_err(|e| format!("Failed read_link {}: {e}", src_path.display()))?;
                    let _ = std::os::unix::fs::symlink(target, &dst_path);
                }
                continue;
            }
            if ft.is_dir() {
                if SYMLINK_HEAVY_DIRS.contains(&name_str.as_ref()) {
                    #[cfg(unix)]
                    {
                        let _ = std::os::unix::fs::symlink(&src_path, &dst_path);
                        continue;
                    }
                }
                if depth > 16 {
                    continue;
                }
                walk(&src_path, &dst_path, depth + 1)?;
            } else if ft.is_file() {
                fs::copy(&src_path, &dst_path)
                    .map_err(|e| format!("Failed copying {}: {e}", src_path.display()))?;
            }
        }
        Ok(())
    }
    walk(src_root, dst_root, 0)
}

fn run_shell_cmd(cmd: &str, cwd: &Path, timeout_secs: u64) -> ProcResult {
    #[cfg(unix)]
    {
        run_lean_process("sh", &["-c", cmd], cwd, None, timeout_secs)
    }
    #[cfg(windows)]
    {
        run_lean_process("cmd", &["/C", cmd], cwd, None, timeout_secs)
    }
}

fn default_verify_command(spec: &ProjectSpec, cli_cmd: Option<&str>) -> Option<String> {
    if let Some(c) = cli_cmd.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(c.to_string());
    }
    if let Some(ref f) = spec.proofs.falsify {
        if let Some(c) = f.verify_cmd.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(c.to_string());
        }
    }
    for lp in &spec.proofs.lean_projects {
        if let Some(c) = lp.parity_cmd.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(c.to_string());
        }
    }
    if !spec.verify.commands.is_empty() {
        let joined: Vec<&str> = spec
            .verify
            .commands
            .iter()
            .map(|c| c.cmd.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if !joined.is_empty() {
            return Some(joined.join(" && "));
        }
    }
    None
}

fn auto_discover_mutants(
    repo_root: &Path,
    files: &[String],
    max_mutants: usize,
) -> Vec<FalsifyTargetSpec> {
    const OPS: &[(&str, &str, &str)] = &[
        ("eq-flip", " === ", " !== "),
        ("neq-flip", " !== ", " === "),
        ("and-or", " && ", " || "),
        ("or-and", " || ", " && "),
        ("ge-lt", " >= ", " < "),
        ("le-gt", " <= ", " > "),
        ("ret-false", "return false;", "return true;"),
        ("ret-true", "return true;", "return false;"),
    ];
    let mut out = Vec::new();
    let mut seen_files: BTreeSet<String> = BTreeSet::new();
    for rel in files {
        if out.len() >= max_mutants {
            break;
        }
        let clean = rel.trim().replace('\\', "/");
        if clean.is_empty() || !seen_files.insert(clean.clone()) {
            continue;
        }
        let abs = repo_root.join(&clean);
        let Ok(raw) = fs::read_to_string(&abs) else {
            continue;
        };
        for (line_idx, line) in raw.lines().enumerate() {
            if out.len() >= max_mutants {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("//")
                || trimmed.starts_with('#')
                || trimmed.starts_with('*')
                || trimmed.starts_with("import ")
            {
                continue;
            }
            for (tag, pat, rep) in OPS {
                if line.contains(pat) {
                    let mutated_line = line.replacen(pat, rep, 1);
                    if mutated_line != line && raw.matches(line).count() == 1 {
                        out.push(FalsifyTargetSpec {
                            id: format!("auto:{}:{}:{}", clean, line_idx + 1, tag),
                            file: clean.clone(),
                            find: line.to_string(),
                            replace: mutated_line,
                            verify_cmd: None,
                        });
                        break;
                    }
                }
            }
        }
    }
    out
}

fn error_outcome(
    exit_code: i32,
    baseline_cmd: String,
    min_kill_rate_pct: u32,
    rule: &str,
    message: String,
    remediation: &str,
    started: Instant,
) -> FalsifyOutcome {
    FalsifyOutcome {
        exit_code,
        baseline_passed: false,
        baseline_cmd,
        total: 0,
        killed: 0,
        survived: 0,
        kill_rate_pct: 0,
        min_kill_rate_pct,
        mutants: Vec::new(),
        findings: vec![ProjectFinding {
            rule: rule.into(),
            category: "proof".into(),
            severity: "error".into(),
            file: None,
            line: None,
            message,
            remediation: remediation.into(),
            details: BTreeMap::new(),
        }],
        duration_ms: started.elapsed().as_millis(),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_falsify(
    repo_root: &Path,
    spec: &ProjectSpec,
    cli_cmd: Option<&str>,
    cli_files: &[PathBuf],
    max_mutants: usize,
    min_kill_rate_override: Option<u32>,
    timeout_override: Option<u64>,
) -> FalsifyOutcome {
    let t0 = Instant::now();
    let resolved_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let min_kill_rate_pct = min_kill_rate_override
        .or_else(|| spec.proofs.falsify.as_ref().map(|f| f.min_kill_rate_pct))
        .unwrap_or(100);
    let timeout_secs = timeout_override
        .or_else(|| spec.proofs.falsify.as_ref().map(|f| f.timeout_seconds))
        .unwrap_or(120);

    let Some(base_cmd) = default_verify_command(spec, cli_cmd) else {
        return error_outcome(
            EXIT_TOOL_ERROR,
            String::new(),
            min_kill_rate_pct,
            "FALSIFY_NO_VERIFY_CMD",
            "No verification command configured for `birkin falsify`.".into(),
            "Pass `--cmd <command>` or declare `proofs.falsify.verify_cmd` or `verify.commands`.",
            t0,
        );
    };

    let mut targets: Vec<FalsifyTargetSpec> = Vec::new();
    if cli_files.is_empty() {
        if let Some(ref fspec) = spec.proofs.falsify {
            targets.extend(fspec.targets.iter().cloned());
        }
    }
    if targets.is_empty() {
        let mut candidate_files: Vec<String> = cli_files
            .iter()
            .map(|p| {
                p.strip_prefix(&resolved_root)
                    .unwrap_or(p)
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        if candidate_files.is_empty() {
            for lp in &spec.proofs.lean_projects {
                candidate_files.extend(lp.bindings.iter().cloned());
            }
        }
        targets = auto_discover_mutants(&resolved_root, &candidate_files, max_mutants.max(1));
    }
    if max_mutants > 0 && targets.len() > max_mutants {
        targets.truncate(max_mutants);
    }

    if targets.is_empty() {
        return error_outcome(
            EXIT_STATIC,
            base_cmd,
            min_kill_rate_pct,
            "FALSIFY_NO_MUTANTS",
            "No mutation targets found for `birkin falsify` (fail-closed).".into(),
            "Declare `proofs.falsify.targets`, declare `proofs.lean_projects[].bindings`, or pass `--file <path>`.",
            t0,
        );
    }

    let tmp = match TempDir::new() {
        Ok(t) => t,
        Err(e) => {
            return error_outcome(
                EXIT_TOOL_ERROR,
                base_cmd,
                min_kill_rate_pct,
                "FALSIFY_WORKSPACE_IO_ERROR",
                format!("Failed creating isolated falsify workspace: {e}"),
                "Check temporary directory permissions.",
                t0,
            );
        }
    };
    let sandbox_root = tmp.path();
    if let Err(err) = copy_workspace_isolated(&resolved_root, sandbox_root) {
        return error_outcome(
            EXIT_TOOL_ERROR,
            base_cmd,
            min_kill_rate_pct,
            "FALSIFY_WORKSPACE_IO_ERROR",
            err,
            "Verify repository files are readable.",
            t0,
        );
    }

    let baseline_ok = matches!(
        run_shell_cmd(&base_cmd, sandbox_root, timeout_secs),
        ProcResult::Finished { ok: true, .. }
    );
    if !baseline_ok {
        return error_outcome(
            EXIT_STATIC,
            base_cmd.clone(),
            min_kill_rate_pct,
            "FALSIFY_BASELINE_FAILED",
            format!("Baseline verification `{base_cmd}` failed on unmodified repository."),
            "Fix baseline tests/proofs before running falsification.",
            t0,
        );
    }

    let mut results = Vec::new();
    let mut findings = Vec::new();
    let mut killed = 0usize;
    let mut survived = 0usize;

    for target in &targets {
        let mt0 = Instant::now();
        let file_path = sandbox_root.join(&target.file);
        let cmd = target
            .verify_cmd
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&base_cmd)
            .to_string();

        let Ok(original) = fs::read_to_string(&file_path) else {
            findings.push(ProjectFinding {
                rule: "FALSIFY_TARGET_MISSING".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(target.file.clone()),
                line: None,
                message: format!("Mutation target '{}' file '{}' not found.", target.id, target.file),
                remediation: "Update proofs.falsify.targets[].file to an existing path.".into(),
                details: BTreeMap::new(),
            });
            results.push(MutantResult {
                id: target.id.clone(),
                file: target.file.clone(),
                find: target.find.clone(),
                replace: target.replace.clone(),
                verify_cmd: cmd,
                status: "ERROR".into(),
                exit_code: None,
                duration_ms: mt0.elapsed().as_millis() as u64,
            });
            continue;
        };

        if !original.contains(&target.find) {
            findings.push(ProjectFinding {
                rule: "FALSIFY_PATTERN_NOT_FOUND".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(target.file.clone()),
                line: None,
                message: format!("Mutation target '{}' pattern not found in '{}'.", target.id, target.file),
                remediation: "Update proofs.falsify.targets[].find to match current source.".into(),
                details: BTreeMap::new(),
            });
            results.push(MutantResult {
                id: target.id.clone(),
                file: target.file.clone(),
                find: target.find.clone(),
                replace: target.replace.clone(),
                verify_cmd: cmd,
                status: "ERROR".into(),
                exit_code: None,
                duration_ms: mt0.elapsed().as_millis() as u64,
            });
            continue;
        }

        let mutated = original.replacen(&target.find, &target.replace, 1);
        let outcome = if fs::write(&file_path, &mutated).is_ok() {
            run_shell_cmd(&cmd, sandbox_root, timeout_secs)
        } else {
            ProcResult::SpawnError("failed writing mutant".into())
        };
        let _ = fs::write(&file_path, &original);

        let dur = mt0.elapsed().as_millis() as u64;
        match outcome {
            ProcResult::Finished { ok: false, code, .. } => {
                killed += 1;
                results.push(MutantResult {
                    id: target.id.clone(),
                    file: target.file.clone(),
                    find: target.find.clone(),
                    replace: target.replace.clone(),
                    verify_cmd: cmd,
                    status: "KILLED".into(),
                    exit_code: Some(code),
                    duration_ms: dur,
                });
            }
            ProcResult::Finished { ok: true, code, .. } => {
                survived += 1;
                findings.push(ProjectFinding {
                    rule: "FALSIFY_MUTANT_SURVIVED".into(),
                    category: "proof".into(),
                    severity: "error".into(),
                    file: Some(target.file.clone()),
                    line: None,
                    message: format!(
                        "Mutant '{}' survived verification (`{cmd}` passed despite replacing `{}` -> `{}`). Proof/test suite is vacuous for this invariant.",
                        target.id, target.find.trim(), target.replace.trim()
                    ),
                    remediation: "Bind the formal spec to real code with differential parity tests or strengthen assertions so this mutation fails verification.".into(),
                    details: BTreeMap::new(),
                });
                results.push(MutantResult {
                    id: target.id.clone(),
                    file: target.file.clone(),
                    find: target.find.clone(),
                    replace: target.replace.clone(),
                    verify_cmd: cmd,
                    status: "SURVIVED".into(),
                    exit_code: Some(code),
                    duration_ms: dur,
                });
            }
            ProcResult::TimedOut { .. } => {
                killed += 1;
                results.push(MutantResult {
                    id: target.id.clone(),
                    file: target.file.clone(),
                    find: target.find.clone(),
                    replace: target.replace.clone(),
                    verify_cmd: cmd,
                    status: "TIMEOUT".into(),
                    exit_code: None,
                    duration_ms: dur,
                });
            }
            ProcResult::NotFound(m) | ProcResult::SpawnError(m) => {
                findings.push(ProjectFinding {
                    rule: "FALSIFY_EXEC_ERROR".into(),
                    category: "proof".into(),
                    severity: "error".into(),
                    file: Some(target.file.clone()),
                    line: None,
                    message: format!("Mutant '{}' failed to execute `{cmd}`: {m}", target.id),
                    remediation: "Verify command executable is available on PATH.".into(),
                    details: BTreeMap::new(),
                });
                results.push(MutantResult {
                    id: target.id.clone(),
                    file: target.file.clone(),
                    find: target.find.clone(),
                    replace: target.replace.clone(),
                    verify_cmd: cmd,
                    status: "ERROR".into(),
                    exit_code: None,
                    duration_ms: dur,
                });
            }
        }
    }

    let total = results.len();
    let kill_rate_pct = if total == 0 {
        0
    } else {
        ((killed as u64 * 100) / (total as u64)) as u32
    };
    let has_errors = findings.iter().any(|f| f.severity == "error");
    let exit_code = if has_errors || kill_rate_pct < min_kill_rate_pct {
        EXIT_STATIC
    } else {
        EXIT_PASS
    };

    FalsifyOutcome {
        exit_code,
        baseline_passed: true,
        baseline_cmd: base_cmd,
        total,
        killed,
        survived,
        kill_rate_pct,
        min_kill_rate_pct,
        mutants: results,
        findings,
        duration_ms: t0.elapsed().as_millis(),
    }
}
