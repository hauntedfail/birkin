//! Zero-trust worker evidence verification and bounded convergence loop engine.
//!
//! Orchestrators never trust worker self-reports: Rust independently snapshots the live
//! working tree digest, verifies file-scope containment, replays declared verification
//! commands (or verifies tree-bound Birkin receipts), compares worker claims against
//! observed results, tracks orchestrator-owned attempt history/failure signatures, and
//! delegates all admission and next-action decisions to the Lean 4 decision kernel
//! (`BirkinSpec.UnitConvergence`, `op: "unit_convergence_admit"`).

use crate::config_utils::sha256_hex;
use crate::lean_certify::{run_and_audit_certificate, CertificationOutcome};
use crate::lean_kernel::{invoke_kernel_raw, parse_verdict, KernelVerdict};
use crate::ledger::{git_revision_state, verify_receipts_for_current_state};
use crate::project_models::ProjectSpec;
use crate::scope_contract::{collect_git_changed_paths, verify_task_scope_checked, PathAuthority};
pub use crate::unit_models::{
    build_proof_definition, definitions_are_disclosed, AttemptRecord, CheckDefinition,
    ChecksManifest, KernelUnitConvergenceRequest, ReplayedCheckResult, WorkerClaimedCheck,
    WorkerHandoffDocument,
};
use crate::workflow_models::{ActiveUnitRecord, PlanTaskSpec};
use chrono::Utc;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitConvergenceKernelVerdict {
    pub verdict: KernelVerdict,
    pub next_action: String,
    pub stalled: bool,
}

#[derive(Debug, Clone)]
pub struct UnitEvaluateOptions {
    pub staged: bool,
    pub explicit_paths: Vec<String>,
    pub replay: bool,
    pub required_receipts: Vec<String>,
    pub max_attempts: usize,
    pub require_review: bool,
    pub review_receipt_command: String,
    pub record_history: bool,
}

#[derive(Debug, Clone)]
pub struct UnitEvaluateOutcome {
    pub kernel_request: KernelUnitConvergenceRequest,
    pub kernel_verdict: UnitConvergenceKernelVerdict,
    pub live_tree_digest: Option<String>,
    pub observed_changed_files: Vec<String>,
    pub check_definitions: Vec<CheckDefinition>,
    pub replayed_checks: Vec<ReplayedCheckResult>,
    pub claim_mismatches: Vec<String>,
    pub scope_findings: Vec<String>,
    pub failure_signature: Option<String>,
    pub proof_definition: Value,
}

pub fn eval_unit_convergence(
    req: &KernelUnitConvergenceRequest,
) -> Result<UnitConvergenceKernelVerdict, String> {
    let mut payload = serde_json::to_value(req).map_err(|e| e.to_string())?;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("op".into(), json!("unit_convergence_admit"));
    }
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    let verdict = parse_verdict(&bin, &resp)?;
    let next_action = resp
        .get("next_action")
        .and_then(Value::as_str)
        .ok_or_else(|| "Lean kernel response missing string 'next_action'".to_string())?
        .to_string();
    let stalled = resp
        .get("stalled")
        .and_then(Value::as_bool)
        .ok_or_else(|| "Lean kernel response missing boolean 'stalled'".to_string())?;
    Ok(UnitConvergenceKernelVerdict {
        verdict,
        next_action,
        stalled,
    })
}

pub fn derive_checks_from_task(task: &PlanTaskSpec) -> Vec<CheckDefinition> {
    task.verification
        .iter()
        .enumerate()
        .filter_map(|(idx, raw)| {
            let cmd = raw.method.trim();
            if cmd.is_empty() {
                None
            } else {
                Some(CheckDefinition {
                    id: format!("verify-{}", idx + 1),
                    kind: "measured_command".to_string(),
                    command: cmd.to_string(),
                    pass_condition: raw.expected.trim().to_string(),
                    boundary: "Measured shell command exit status on live working tree; proves command exited 0 on current snapshot, does not formally prove absence of untested edge cases.".to_string(),
                    timeout_seconds: None,
                })
            }
        })
        .collect()
}

fn run_shell_check(repo_root: &Path, command: &str) -> Result<(i32, String, u64), String> {
    let t0 = Instant::now();
    #[cfg(windows)]
    let out = Command::new("cmd")
        .args(["/C", command])
        .current_dir(repo_root)
        .output();
    #[cfg(not(windows))]
    let out = Command::new("sh")
        .args(["-c", command])
        .current_dir(repo_root)
        .output();
    let out = out.map_err(|e| format!("Failed spawning check command '{command}': {e}"))?;
    let code = out.status.code().unwrap_or(-1);
    let mut combined = Vec::with_capacity(out.stdout.len() + out.stderr.len() + 1);
    combined.extend_from_slice(&out.stdout);
    combined.push(b'\n');
    combined.extend_from_slice(&out.stderr);
    let digest = sha256_hex(&combined);
    Ok((code, digest, t0.elapsed().as_millis() as u64))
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
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compute_failure_signature(
    replayed: &[ReplayedCheckResult],
    scope_ok: bool,
    mutation_clean: bool,
    claim_mismatches: &[String],
    tree_bound: bool,
    defs_ok: bool,
    replayed_ok: bool,
    review_ok: bool,
) -> Option<String> {
    let failed_ids: Vec<String> = replayed
        .iter()
        .filter(|c| !c.passed)
        .map(|c| format!("{}:{}", c.id, c.observed_exit_code))
        .collect();
    if failed_ids.is_empty()
        && scope_ok
        && mutation_clean
        && claim_mismatches.is_empty()
        && tree_bound
        && defs_ok
        && replayed_ok
        && review_ok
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
    });
    Some(sha256_hex(payload.to_string().as_bytes()))
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_unit_convergence(
    repo_root: &Path,
    spec: &ProjectSpec,
    task: &PlanTaskSpec,
    handoff: &WorkerHandoffDocument,
    explicit_checks: Option<&ChecksManifest>,
    active_units: &[ActiveUnitRecord],
    history_path: Option<&Path>,
    opts: &UnitEvaluateOptions,
) -> Result<UnitEvaluateOutcome, String> {
    if handoff.task_id.trim() != task.id.trim() {
        return Err(format!(
            "Handoff task_id '{}' does not match requested task '{}'",
            handoff.task_id, task.id
        ));
    }

    let rev = git_revision_state(repo_root, None);
    let live_tree_digest = rev.tree_digest.clone();
    let evidence_bound_to_tree = live_tree_digest
        .as_deref()
        .is_some_and(|live| !live.is_empty() && live == handoff.claimed_tree_digest.trim());

    let observed_changed_files = if opts.explicit_paths.is_empty() {
        collect_git_changed_paths(repo_root, opts.staged)?
    } else {
        opts.explicit_paths.clone()
    };
    let (scope_outcome, _) = verify_task_scope_checked(
        repo_root,
        task,
        &observed_changed_files,
        PathAuthority::SourceEdit,
        active_units,
    )?;
    if let Some(kerr) = scope_outcome.kernel_error {
        return Err(kerr);
    }
    let scope_verified = scope_outcome.admitted;
    let scope_findings: Vec<String> = scope_outcome
        .findings
        .iter()
        .map(|f| format!("[{}] {}", f.rule, f.message))
        .collect();

    let check_definitions = match explicit_checks {
        Some(manifest) => manifest.checks.clone(),
        None => derive_checks_from_task(task),
    };
    let definitions_disclosed = definitions_are_disclosed(&check_definitions);

    let claimed_by_id: BTreeMap<&str, &WorkerClaimedCheck> = handoff
        .claimed_checks
        .iter()
        .map(|c| (c.id.as_str(), c))
        .collect();
    let mut replayed_checks = Vec::new();
    let mut claim_mismatches = Vec::new();
    let mut checks_replayed_by_orchestrator = false;
    let mut observed_check_count = 0usize;
    let mut failed_check_count = 0usize;

    if opts.replay {
        if definitions_disclosed {
            checks_replayed_by_orchestrator = true;
            for def in &check_definitions {
                let (code, digest, dur_ms) = run_shell_check(repo_root, &def.command)?;
                let passed = code == 0;
                observed_check_count += 1;
                if !passed {
                    failed_check_count += 1;
                }
                let claimed = claimed_by_id.get(def.id.as_str()).copied();
                let mut claim_matched = true;
                match claimed {
                    None => {
                        claim_matched = false;
                        claim_mismatches.push(format!(
                            "check '{}': missing from worker claimed_checks (observed exit={code})",
                            def.id
                        ));
                    }
                    Some(c) => {
                        if c.exit_code != code {
                            claim_matched = false;
                            claim_mismatches.push(format!(
                                "check '{}': worker claimed exit={}, orchestrator observed exit={code}",
                                def.id, c.exit_code
                            ));
                        }
                        if let Some(ref claimed_sha) = c.output_sha256 {
                            if claimed_sha.trim() != digest {
                                claim_matched = false;
                                claim_mismatches.push(format!(
                                    "check '{}': worker output_sha256 mismatch",
                                    def.id
                                ));
                            }
                        }
                    }
                }
                replayed_checks.push(ReplayedCheckResult {
                    id: def.id.clone(),
                    kind: def.kind.clone(),
                    command: def.command.clone(),
                    pass_condition: def.pass_condition.clone(),
                    boundary: def.boundary.clone(),
                    observed_exit_code: code,
                    worker_claimed_exit_code: claimed.map(|c| c.exit_code),
                    passed,
                    claim_matched,
                    output_sha256: digest,
                    duration_ms: dur_ms,
                });
            }
        }
    } else if !opts.required_receipts.is_empty() {
        let receipt_check =
            verify_receipts_for_current_state(repo_root, spec, &opts.required_receipts, false);
        let ok = receipt_check.get("status").and_then(Value::as_str) == Some("PASS");
        let missing = receipt_check
            .get("missing")
            .and_then(Value::as_array)
            .map_or(opts.required_receipts.len(), Vec::len);
        checks_replayed_by_orchestrator = ok;
        observed_check_count = opts.required_receipts.len();
        failed_check_count = if ok { 0 } else { missing.max(1) };
    }

    if !handoff.claimed_changed_files.is_empty() {
        let claimed_set: BTreeSet<&str> = handoff
            .claimed_changed_files
            .iter()
            .map(String::as_str)
            .collect();
        let observed_set: BTreeSet<&str> = observed_changed_files
            .iter()
            .map(String::as_str)
            .collect();
        for missing in observed_set.difference(&claimed_set) {
            claim_mismatches.push(format!(
                "changed file '{missing}' observed on disk but omitted from worker claimed_changed_files"
            ));
        }
    }

    let mutation_clean = handoff.failed_edits == 0 && handoff.baseline_regressions == 0;
    if handoff.claimed_status.eq_ignore_ascii_case("pass")
        && (failed_check_count > 0 || !scope_verified || !mutation_clean)
    {
        claim_mismatches.push(
            "worker claimed_status='pass' contradicts observed check failures, scope violation, or dirty mutation".to_string(),
        );
    }

    let worker_claims_match_observed = claim_mismatches.is_empty();

    let independent_review_passed = if opts.require_review {
        let review_cmd = vec![opts.review_receipt_command.clone()];
        let receipt_ok =
            verify_receipts_for_current_state(repo_root, spec, &review_cmd, false)
                .get("status")
                .and_then(Value::as_str)
                == Some("PASS");
        let distinct_reviewer = match (&handoff.worker_identity, &handoff.reviewer_identity) {
            (Some(w), Some(r)) => {
                !w.trim().is_empty() && !r.trim().is_empty() && w.trim() != r.trim()
            }
            _ => true,
        };
        receipt_ok && distinct_reviewer
    } else {
        true
    };

    let prior = match history_path {
        Some(p) => load_attempt_history(p, &task.id)?,
        None => Vec::new(),
    };
    let attempt = prior.len() + 1;
    let has_prev_attempt = !prior.is_empty();
    let prev_failed_check_count = prior.last().map_or(0, |r| r.failed_check_count);

    let failure_signature = compute_failure_signature(
        &replayed_checks,
        scope_verified,
        mutation_clean,
        &claim_mismatches,
        evidence_bound_to_tree,
        definitions_disclosed,
        checks_replayed_by_orchestrator,
        independent_review_passed,
    );
    let repeated_failure_signature = failure_signature.as_deref().is_some_and(|sig| {
        prior
            .iter()
            .any(|rec| rec.failure_signature.as_deref() == Some(sig))
    });

    let kernel_request = KernelUnitConvergenceRequest {
        evidence_bound_to_tree,
        definitions_disclosed,
        checks_replayed_by_orchestrator,
        worker_claims_match_observed,
        scope_verified,
        mutation_clean,
        infra_failure: handoff.infra_failure,
        observed_check_count,
        failed_check_count,
        attempt,
        max_attempts: opts.max_attempts,
        has_prev_attempt,
        prev_failed_check_count,
        repeated_failure_signature,
        strategy_pivoted: handoff.strategy_pivoted,
        independent_review_required: opts.require_review,
        independent_review_passed,
    };

    let kernel_verdict = eval_unit_convergence(&kernel_request)?;

    if opts.record_history {
        if let Some(p) = history_path {
            let rec = AttemptRecord {
                task_id: task.id.clone(),
                attempt,
                tree_digest: live_tree_digest.clone(),
                observed_check_count,
                failed_check_count,
                failure_signature: failure_signature.clone(),
                next_action: kernel_verdict.next_action.clone(),
                admitted: kernel_verdict.verdict.admitted,
                recorded_at: Utc::now().to_rfc3339(),
            };
            append_attempt_history(p, &rec)?;
        }
    }

    let proof_definition = build_proof_definition(&check_definitions);

    Ok(UnitEvaluateOutcome {
        kernel_request,
        kernel_verdict,
        live_tree_digest,
        observed_changed_files,
        check_definitions,
        replayed_checks,
        claim_mismatches,
        scope_findings,
        failure_signature,
        proof_definition,
    })
}

fn lean_bool(b: bool) -> &'static str {
    if b { "true" } else { "false" }
}

pub fn certify_unit_convergence(
    req: &KernelUnitConvergenceRequest,
    emit_proof: Option<&Path>,
) -> Result<CertificationOutcome, String> {
    let src = format!(
        "import BirkinSpec.UnitConvergence\n\
         open BirkinSpec\n\n\
         private def ev : UnitEvalEvidence := {{\n\
           evidenceBoundToTree := {},\n\
           definitionsDisclosed := {},\n\
           checksReplayedByOrchestrator := {},\n\
           workerClaimsMatchObserved := {},\n\
           scopeVerified := {},\n\
           mutationClean := {},\n\
           infraFailure := {},\n\
           observedCheckCount := {},\n\
           failedCheckCount := {},\n\
           attempt := {},\n\
           maxAttempts := {},\n\
           hasPrevAttempt := {},\n\
           prevFailedCheckCount := {},\n\
           repeatedFailureSignature := {},\n\
           strategyPivoted := {},\n\
           independentReviewRequired := {},\n\
           independentReviewPassed := {}\n\
         }}\n\n\
         theorem certified : unitAccepted ev = true := by decide\n\n\
         #print axioms certified\n",
        lean_bool(req.evidence_bound_to_tree),
        lean_bool(req.definitions_disclosed),
        lean_bool(req.checks_replayed_by_orchestrator),
        lean_bool(req.worker_claims_match_observed),
        lean_bool(req.scope_verified),
        lean_bool(req.mutation_clean),
        lean_bool(req.infra_failure),
        req.observed_check_count,
        req.failed_check_count,
        req.attempt,
        req.max_attempts,
        lean_bool(req.has_prev_attempt),
        req.prev_failed_check_count,
        lean_bool(req.repeated_failure_signature),
        lean_bool(req.strategy_pivoted),
        lean_bool(req.independent_review_required),
        lean_bool(req.independent_review_passed),
    );
    run_and_audit_certificate(
        "unit-convergence".into(),
        "certified".into(),
        &["certified".to_string()],
        &src,
        emit_proof,
    )
}
