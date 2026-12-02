//! Timeout-enforced shell check runner, exclusive attempt-history locking,
//! check-set fingerprinting, and verified ledger receipt lookups for `birkin unit evaluate`.

use crate::config_utils::sha256_hex;
use crate::ledger::{
    canonical_spec_sha256, git_revision_state, read_receipts, resolve_ledger_path, verify_chain,
};
use crate::project_models::ProjectSpec;
use crate::unit_models::{
    AttemptRecord, CheckDefinition, ReplayedCheckResult, WorkerClaimedCheck,
};
use chrono::Utc;
use serde_json::{json, Map, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct ShellCheckRun {
    pub exit_code: i32,
    pub timed_out: bool,
    pub output_sha256: String,
    pub duration_ms: u64,
}

#[cfg(unix)]
fn terminate_process_tree(child: &mut std::process::Child) {
    let pid = child.id() as libc::pid_t;
    if pid > 0 {
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(windows)]
fn terminate_process_tree(child: &mut std::process::Child) {
    let pid = child.id().to_string();
    let _ = Command::new("taskkill")
        .args(["/PID", &pid, "/T", "/F"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

/// Run a declared shell check while draining stdout/stderr concurrently and enforcing
/// an absolute wall-clock timeout. Timed-out checks are killed and returned with
/// `timed_out = true` and `exit_code = 124` (never admitted as passing).
pub fn run_shell_check_with_timeout(
    repo_root: &Path,
    command: &str,
    timeout_secs: u64,
) -> Result<ShellCheckRun, String> {
    let t0 = Instant::now();
    let deadline = Duration::from_secs(timeout_secs.max(1));

    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.args(["/C", command]);
        c
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.args(["-c", command]);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                c.pre_exec(|| {
                    libc::setsid();
                    Ok(())
                });
            }
        }
        c
    };

    let mut child = cmd
        .current_dir(repo_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed spawning check command '{command}': {e}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) => {
                if t0.elapsed() >= deadline {
                    timed_out = true;
                    terminate_process_tree(&mut child);
                    break 124;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                terminate_process_tree(&mut child);
                return Err(format!("Failed waiting on check command '{command}': {e}"));
            }
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    let mut combined = Vec::with_capacity(stdout.len() + stderr.len() + 16);
    combined.extend_from_slice(&stdout);
    combined.push(b'\n');
    combined.extend_from_slice(&stderr);
    if timed_out {
        combined.extend_from_slice(b"\n[BIRKIN_CHECK_TIMEOUT]");
    }
    let output_sha256 = sha256_hex(&combined);
    Ok(ShellCheckRun {
        exit_code,
        timed_out,
        output_sha256,
        duration_ms: t0.elapsed().as_millis() as u64,
    })
}

/// Exclusive advisory file lock guarding read -> evaluate -> certify -> append
/// on a unit convergence history file so concurrent evaluations cannot double-allocate slots.
#[derive(Debug)]
pub struct HistoryLockGuard {
    _lock_file: File,
    pub history_path: PathBuf,
}

impl HistoryLockGuard {
    pub fn acquire(history_path: &Path) -> Result<Self, String> {
        if let Some(parent) = history_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("Failed creating history dir {}: {e}", parent.display())
                })?;
            }
        }
        let mut lock_os = history_path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("Failed opening history lock {}: {e}", lock_path.display()))?;
        lock_file
            .lock()
            .map_err(|e| format!("Failed locking history {}: {e}", lock_path.display()))?;
        Ok(Self {
            _lock_file: lock_file,
            history_path: history_path.to_path_buf(),
        })
    }
}

pub fn load_attempt_history(path: &Path, task_id: &str) -> Result<Vec<AttemptRecord>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading attempt history {}: {e}", path.display()))?;
    let mut records = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: AttemptRecord = serde_json::from_str(trimmed).map_err(|e| {
            format!(
                "Corrupt attempt history line {} in {}: {e}",
                idx + 1,
                path.display()
            )
        })?;
        if rec.task_id == task_id {
            records.push(rec);
        }
    }
    Ok(records)
}

pub fn append_attempt_history(path: &Path, record: &AttemptRecord) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating history dir {}: {e}", parent.display()))?;
        }
    }
    let mut fh = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("Failed opening history {}: {e}", path.display()))?;
    let line = serde_json::to_string(record).map_err(|e| e.to_string())?;
    writeln!(fh, "{line}")
        .map_err(|e| format!("Failed appending history {}: {e}", path.display()))?;
    fh.flush()
        .map_err(|e| format!("Failed flushing history {}: {e}", path.display()))?;
    Ok(())
}

/// Deterministic SHA-256 fingerprint of the disclosed check set so progress is
/// only compared across equivalent check definitions.
pub fn compute_check_set_sha256(defs: &[CheckDefinition]) -> String {
    let mut canonical: Vec<Value> = defs
        .iter()
        .map(|d| {
            json!({
                "id": d.id.trim(),
                "kind": d.kind.trim(),
                "command": d.command.trim(),
                "pass_condition": d.pass_condition.trim(),
                "boundary": d.boundary.trim(),
                "receipt_command": d.receipt_command.as_deref().map(str::trim),
            })
        })
        .collect();
    canonical.sort_by_key(|a| a.to_string());
    sha256_hex(Value::Array(canonical).to_string().as_bytes())
}

#[derive(Debug, Clone)]
pub struct MatchedLedgerReceipt {
    pub command: String,
    pub exit_code: i32,
    pub outcome: String,
    pub receipt_sha256: String,
    pub duration_ms: u64,
    pub meta: Map<String, Value>,
}

fn ledger_relative_ignore(repo_root: &Path, ledger_path: &Path) -> Option<String> {
    let root = fs::canonicalize(repo_root).ok()?;
    let lp = fs::canonicalize(ledger_path).unwrap_or_else(|_| ledger_path.to_path_buf());
    let rel = lp.strip_prefix(&root).ok()?;
    Some(
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

/// Look up the latest verified ledger receipt matching the current live working tree
/// (`tree_digest`, `git_head`, `spec_sha256`) for `command`.
pub fn lookup_latest_receipt_for_current_state(
    repo_root: &Path,
    spec: &ProjectSpec,
    command: &str,
    require_pass: bool,
) -> (bool, Option<MatchedLedgerReceipt>) {
    let ledger_path = resolve_ledger_path(repo_root, spec);
    let entries = read_receipts(&ledger_path);
    let (chain_ok, _) = verify_chain(&entries);
    if !chain_ok {
        return (false, None);
    }
    let ignore_rel = ledger_relative_ignore(repo_root, &ledger_path);
    let rev = git_revision_state(repo_root, ignore_rel.as_deref());
    let Some(ref td) = rev.tree_digest else {
        return (true, None);
    };
    let spec_sha = canonical_spec_sha256(spec);
    for entry in entries.iter().rev() {
        if entry.get("_corrupt").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        if entry.get("command").and_then(Value::as_str) != Some(command) {
            continue;
        }
        if entry.get("spec_sha256").and_then(Value::as_str) != Some(spec_sha.as_str()) {
            continue;
        }
        if entry.get("tree_digest").and_then(Value::as_str) != Some(td.as_str()) {
            continue;
        }
        if let Some(ref gh) = rev.git_head {
            if entry.get("git_head").and_then(Value::as_str) != Some(gh.as_str()) {
                continue;
            }
        }
        let Some(exit_code) = entry.get("exit_code").and_then(Value::as_i64) else {
            continue;
        };
        let Some(outcome) = entry.get("outcome").and_then(Value::as_str) else {
            continue;
        };
        if require_pass && (exit_code != 0 || outcome != "PASS") {
            continue;
        }
        let receipt_sha256 = entry
            .get("receipt_sha256")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let duration_ms = entry
            .get("duration_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let meta = entry
            .get("meta")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        return (
            true,
            Some(MatchedLedgerReceipt {
                command: command.to_string(),
                exit_code: exit_code as i32,
                outcome: outcome.to_string(),
                receipt_sha256,
                duration_ms,
                meta,
            }),
        );
    }
    (true, None)
}

/// Look up the trusted worker identity from the latest passing `unit-admit` receipt
/// for `task_id` in a verified hash-chained ledger.
pub fn lookup_latest_task_admit_worker_identity(
    repo_root: &Path,
    spec: &ProjectSpec,
    task_id: &str,
) -> Option<String> {
    let ledger_path = resolve_ledger_path(repo_root, spec);
    let entries = read_receipts(&ledger_path);
    let (chain_ok, _) = verify_chain(&entries);
    if !chain_ok {
        return None;
    }
    for entry in entries.iter().rev() {
        if entry.get("_corrupt").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        if entry.get("command").and_then(Value::as_str) != Some("unit-admit") {
            continue;
        }
        if entry.get("exit_code").and_then(Value::as_i64) != Some(0)
            || entry.get("outcome").and_then(Value::as_str) != Some("PASS")
        {
            continue;
        }
        let Some(meta) = entry.get("meta").and_then(Value::as_object) else {
            continue;
        };
        if meta.get("task").and_then(Value::as_str) != Some(task_id) {
            continue;
        }
        if let Some(id) = meta.get("worker_identity").and_then(Value::as_str) {
            let trimmed = id.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Transactional handle holding the exclusive history lock until final admission
/// (including optional Mode B `--certify`) completes and is persisted.
#[derive(Debug)]
pub struct PendingHistoryCommit {
    pub(crate) _lock: HistoryLockGuard,
    pub(crate) enabled: bool,
    pub(crate) path: PathBuf,
    pub(crate) task_id: String,
    pub(crate) attempt: usize,
    pub(crate) tree_digest: Option<String>,
    pub(crate) check_set_sha256: String,
    pub(crate) observed_check_count: usize,
    pub(crate) failed_check_count: usize,
    pub(crate) failure_signature: Option<String>,
}

impl PendingHistoryCommit {
    pub fn history_path(&self) -> &Path {
        &self.path
    }

    pub fn commit(self, final_admitted: bool, final_next_action: &str) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        let rec = AttemptRecord {
            task_id: self.task_id,
            attempt: self.attempt,
            tree_digest: self.tree_digest,
            check_set_sha256: Some(self.check_set_sha256),
            observed_check_count: self.observed_check_count,
            failed_check_count: self.failed_check_count,
            failure_signature: self.failure_signature,
            next_action: final_next_action.to_string(),
            admitted: final_admitted,
            recorded_at: Utc::now().to_rfc3339(),
        };
        append_attempt_history(&self.path, &rec)
    }
}

pub fn normalize_rel_path(p: &str) -> String {
    let slash = p.trim().replace('\\', "/");
    slash.strip_prefix("./").unwrap_or(&slash).to_string()
}

pub fn compare_claimed_check(
    def_id: &str,
    observed_code: i32,
    observed_digest: &str,
    timed_out: bool,
    claimed: Option<&WorkerClaimedCheck>,
    claim_mismatches: &mut Vec<String>,
) -> bool {
    let mut matched = true;
    match claimed {
        None => {
            matched = false;
            claim_mismatches.push(format!(
                "check '{def_id}': missing from worker claimed_checks (observed exit={observed_code})"
            ));
        }
        Some(c) => {
            if timed_out {
                matched = false;
                claim_mismatches.push(format!(
                    "check '{def_id}': timed out during independent replay (worker claimed exit={})",
                    c.exit_code
                ));
            } else if c.exit_code != observed_code {
                matched = false;
                claim_mismatches.push(format!(
                    "check '{def_id}': worker claimed exit={}, orchestrator observed exit={observed_code}",
                    c.exit_code
                ));
            }
            if let Some(ref claimed_sha) = c.output_sha256 {
                if claimed_sha.trim() != observed_digest {
                    matched = false;
                    claim_mismatches.push(format!(
                        "check '{def_id}': worker output_sha256 mismatch"
                    ));
                }
            }
        }
    }
    matched
}

#[allow(clippy::too_many_arguments)]
pub fn compute_failure_signature(
    replayed: &[ReplayedCheckResult],
    scope_ok: bool,
    mutation_clean: bool,
    claim_mismatches: &[String],
    tree_bound: bool,
    defs_ok: bool,
    replayed_ok: bool,
    review_ok: bool,
    check_set_changed: bool,
) -> Option<String> {
    let failed_ids: Vec<String> = replayed
        .iter()
        .filter(|c| !c.passed)
        .map(|c| {
            if c.timed_out {
                format!("{}:timeout", c.id)
            } else {
                format!("{}:{}", c.id, c.observed_exit_code)
            }
        })
        .collect();
    if failed_ids.is_empty()
        && scope_ok
        && mutation_clean
        && claim_mismatches.is_empty()
        && tree_bound
        && defs_ok
        && replayed_ok
        && review_ok
        && !check_set_changed
    {
        return None;
    }
    let payload = json!({
        "failed_checks": failed_ids,
        "scope_ok": scope_ok,
        "mutation_clean": mutation_clean,
        "claim_mismatches": claim_mismatches,
        "tree_bound": tree_bound,
        "defs_ok": defs_ok,
        "replayed_ok": replayed_ok,
        "review_ok": review_ok,
        "check_set_changed": check_set_changed,
    });
    Some(sha256_hex(payload.to_string().as_bytes()))
}
