//! CLI handler for `birkin unit evaluate` — zero-trust worker evaluation and
//! bounded convergence gate backed by `BirkinSpec.UnitConvergence`.

use crate::constants::{EXIT_PASS, EXIT_STATIC};
use crate::lean_certify::{attach_attestation, CertificationOutcome};
use crate::plan_contract::load_plan_document;
use crate::unit_convergence::{
    certify_unit_convergence, evaluate_unit_convergence, resolve_certified_verdict,
    ChecksManifest, UnitEvaluateOptions, WorkerHandoffDocument,
};
use crate::workflow_cli::{
    emit_output, emit_tool_error, format_findings, load_workflow_repo, record_workflow_receipt,
    workflow_finding, WorkflowRepoArgs,
};
use crate::workflow_models::{ActiveUnitRecord, REVIEW_CLOSURE_RECEIPT_COMMAND};
use clap::Args;
use serde_json::{json, Map};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Args, Debug, Clone)]
pub struct UnitEvaluateArgs {
    /// Path to plan.json
    #[arg(long)]
    pub plan: PathBuf,
    /// Task ID in plan.json
    #[arg(long)]
    pub task: String,
    /// Path to worker handoff claims JSON (treated as untrusted input)
    #[arg(long)]
    pub handoff: PathBuf,
    /// Optional explicit check definitions manifest JSON (id, kind, command, pass_condition, boundary)
    #[arg(long)]
    pub checks: Option<PathBuf>,
    /// Optional orchestrator-owned attempt history JSONL path (defaults to ~/.birkin/ledger/unit-history/<repo-slug>.jsonl)
    #[arg(long)]
    pub history: Option<PathBuf>,
    /// Optional active units JSON file for concurrent write-disjointness checks
    #[arg(long)]
    pub active_units: Option<PathBuf>,
    /// Require staged changes to match full working tree (fails closed if unstaged/untracked changes exist)
    #[arg(long)]
    pub staged: bool,
    /// Optional additional diagnostic paths to verify alongside full Git working-tree discovery
    #[arg(long = "path")]
    pub paths: Vec<String>,
    /// Skip live command replay (requires per-check receipt_command backed by verified ledger receipts)
    #[arg(long = "no-replay")]
    pub no_replay: bool,
    /// Additional required receipt command(s) when using --no-replay
    #[arg(long = "required-receipt")]
    pub required_receipts: Vec<String>,
    /// Hard attempt budget before forcing stop_escalate (default: 3)
    #[arg(long = "max-attempts", default_value_t = 3)]
    pub max_attempts: usize,
    /// Require an independent review receipt bound to the live tree digest with distinct trusted identities
    #[arg(long = "require-review")]
    pub require_review: bool,
    /// Receipt command name required for independent review (defaults to review-closure-verify)
    #[arg(long = "review-receipt", default_value = REVIEW_CLOSURE_RECEIPT_COMMAND)]
    pub review_receipt: String,
    /// Orchestrator-supplied trusted worker identity for independent review checks (falls back to unit-admit receipt)
    #[arg(long = "worker-identity")]
    pub worker_identity: Option<String>,
    /// Explicitly authorize a changed verification check set across attempts (never resets attempt budget)
    #[arg(long = "allow-check-set-change")]
    pub allow_check_set_change: bool,
    /// Evaluate without appending to history
    #[arg(long = "no-record-history")]
    pub no_record_history: bool,
    #[command(flatten)]
    pub common: WorkflowRepoArgs,
}

pub fn handle_unit_evaluate(args: UnitEvaluateArgs) -> i32 {
    let t0 = Instant::now();
    let (repo_root, spec, _) = match load_workflow_repo(&args.common.repo, args.common.spec.as_deref()) {
        Ok(v) => v,
        Err(e) => return emit_tool_error("unit-evaluate", &e, args.common.as_json),
    };
    let plan_doc = match load_plan_document(&args.plan) {
        Ok(d) => d,
        Err(e) => return emit_tool_error("unit-evaluate", &e, args.common.as_json),
    };
    let Some(task) = plan_doc.tasks.iter().find(|t| t.id == args.task) else {
        return emit_tool_error(
            "unit-evaluate",
            &format!("Task '{}' not found in {}", args.task, args.plan.display()),
            args.common.as_json,
        );
    };
    let handoff_raw = match fs::read_to_string(&args.handoff) {
        Ok(s) => s,
        Err(e) => {
            return emit_tool_error(
                "unit-evaluate",
                &format!("Failed reading worker handoff {}: {e}", args.handoff.display()),
                args.common.as_json,
            )
        }
    };
    let handoff: WorkerHandoffDocument = match serde_json::from_str(&handoff_raw) {
        Ok(d) => d,
        Err(e) => {
            return emit_tool_error(
                "unit-evaluate",
                &format!("Invalid worker handoff JSON in {}: {e}", args.handoff.display()),
                args.common.as_json,
            )
        }
    };
    let explicit_checks: Option<ChecksManifest> = match &args.checks {
        Some(p) => {
            let raw = match fs::read_to_string(p) {
                Ok(s) => s,
                Err(e) => {
                    return emit_tool_error(
                        "unit-evaluate",
                        &format!("Failed reading checks manifest {}: {e}", p.display()),
                        args.common.as_json,
                    )
                }
            };
            match serde_json::from_str(&raw) {
                Ok(m) => Some(m),
                Err(e) => {
                    return emit_tool_error(
                        "unit-evaluate",
                        &format!("Invalid checks manifest JSON in {}: {e}", p.display()),
                        args.common.as_json,
                    )
                }
            }
        }
        None => None,
    };
    let active_units: Vec<ActiveUnitRecord> = match &args.active_units {
        Some(p) => {
            let raw = match fs::read_to_string(p) {
                Ok(s) => s,
                Err(e) => {
                    return emit_tool_error(
                        "unit-evaluate",
                        &format!("Failed reading active units {}: {e}", p.display()),
                        args.common.as_json,
                    )
                }
            };
            match serde_json::from_str(&raw) {
                Ok(u) => u,
                Err(e) => {
                    return emit_tool_error(
                        "unit-evaluate",
                        &format!("Invalid active units JSON in {}: {e}", p.display()),
                        args.common.as_json,
                    )
                }
            }
        }
        None => Vec::new(),
    };

    let opts = UnitEvaluateOptions {
        staged: args.staged,
        explicit_paths: args.paths.clone(),
        replay: !args.no_replay,
        required_receipts: args.required_receipts.clone(),
        max_attempts: args.max_attempts,
        require_review: args.require_review,
        review_receipt_command: args.review_receipt.clone(),
        worker_identity: args.worker_identity.clone(),
        plan_path: Some(args.plan.clone()),
        allow_check_set_change: args.allow_check_set_change,
        record_history: !args.no_record_history,
    };

    let outcome = match evaluate_unit_convergence(
        &repo_root,
        &spec,
        task,
        &handoff,
        explicit_checks.as_ref(),
        &active_units,
        args.history.as_deref(),
        &opts,
    ) {
        Ok(o) => o,
        Err(e) => return emit_tool_error("unit-evaluate", &e, args.common.as_json),
    };

    let cert: Option<CertificationOutcome> =
        if args.common.certify || args.common.emit_proof.is_some() {
            match certify_unit_convergence(
                &outcome.kernel_request,
                args.common.emit_proof.as_deref(),
            ) {
                Ok(c) => Some(c),
                Err(e) => return emit_tool_error("unit-evaluate", &e, args.common.as_json),
            }
        } else {
            None
        };

    let kernel_next_action = outcome.kernel_verdict.next_action.clone();
    let (admitted, final_next_action, cert_reason) = resolve_certified_verdict(
        outcome.kernel_verdict.verdict.admitted,
        &kernel_next_action,
        outcome.kernel_request.attempt,
        outcome.kernel_request.max_attempts,
        cert.as_ref(),
    );

    let history_path_str = outcome
        .history_commit
        .history_path()
        .to_string_lossy()
        .into_owned();
    if let Err(e) = outcome.history_commit.commit(admitted, &final_next_action) {
        return emit_tool_error("unit-evaluate", &e, args.common.as_json);
    }

    let handoff_str = args.handoff.to_string_lossy().into_owned();
    let mut reasons = outcome.kernel_verdict.verdict.reasons.clone();
    let mut findings = Vec::new();
    for reason in &outcome.kernel_verdict.verdict.reasons {
        findings.push(workflow_finding(
            "UNIT_CONVERGENCE_REJECTED",
            Some(handoff_str.clone()),
            reason.clone(),
            "Follow next_action (pivot_diagnose on stall/repeat/claim mismatch, backoff_infra on infra failure, or stop_escalate when budget is exhausted).",
        ));
    }
    if let Some(msg) = cert_reason {
        reasons.push(msg.clone());
        findings.push(workflow_finding(
            "UNIT_CERTIFICATION_FAILED",
            Some(handoff_str.clone()),
            msg,
            "Inspect Lean 4 certificate output and #print axioms audit before retrying admission.",
        ));
    }

    let exit_code = if admitted { EXIT_PASS } else { EXIT_STATIC };
    let dur_ms = t0.elapsed().as_millis();
    let mut meta = Map::new();
    meta.insert("task".into(), json!(args.task));
    meta.insert("attempt".into(), json!(outcome.kernel_request.attempt));
    meta.insert("max_attempts".into(), json!(outcome.kernel_request.max_attempts));
    meta.insert("next_action".into(), json!(final_next_action));
    meta.insert("kernel_next_action".into(), json!(kernel_next_action));
    meta.insert("stalled".into(), json!(outcome.kernel_verdict.stalled));
    meta.insert("admitted".into(), json!(admitted));
    meta.insert("check_set_sha256".into(), json!(outcome.check_set_sha256));
    meta.insert("failure_signature".into(), json!(outcome.failure_signature));

    let mut report = json!({
        "command": "unit-evaluate",
        "project": spec.project.name,
        "repo": repo_root.to_string_lossy(),
        "task": args.task,
        "status": if admitted { "PASS" } else { "FAIL" },
        "exit_code": exit_code,
        "duration_ms": dur_ms as u64,
        "admitted": admitted,
        "next_action": final_next_action,
        "kernel_next_action": kernel_next_action,
        "stalled": outcome.kernel_verdict.stalled,
        "attempt": outcome.kernel_request.attempt,
        "max_attempts": outcome.kernel_request.max_attempts,
        "history_path": history_path_str,
        "check_set_sha256": outcome.check_set_sha256,
        "reasons": reasons,
        "proof_definition": outcome.proof_definition,
        "independent_observations": {
            "live_tree_digest": outcome.live_tree_digest,
            "post_replay_tree_digest": outcome.post_replay_tree_digest,
            "worker_claimed_tree_digest": handoff.claimed_tree_digest,
            "observed_changed_files": outcome.observed_changed_files,
            "scope_findings": outcome.scope_findings,
            "replayed_checks": outcome.replayed_checks,
            "claim_mismatches": outcome.claim_mismatches,
            "failure_signature": outcome.failure_signature,
            "trusted_worker_identity": outcome.trusted_worker_identity,
            "trusted_reviewer_identity": outcome.trusted_reviewer_identity,
        },
        "kernel_request": outcome.kernel_request,
        "findings": findings,
    });
    attach_attestation(&mut meta, &mut report, cert.as_ref());
    let (receipt_sha, receipt_error) = record_workflow_receipt(
        &repo_root,
        &spec,
        "unit-evaluate",
        &args.common.surface,
        args.common.no_receipt,
        exit_code,
        dur_ms,
        &findings,
        std::slice::from_ref(&handoff_str),
        meta,
    );
    report["receipt_sha256"] = json!(receipt_sha);
    report["receipt_error"] = json!(receipt_error);

    let mut lines = vec![format!(
        "birkin unit evaluate ({}): task={} attempt={}/{} status={} next_action={} stalled={} mismatches={} ({dur_ms}ms)",
        spec.project.name,
        args.task,
        outcome.kernel_request.attempt,
        outcome.kernel_request.max_attempts,
        if admitted { "PASS" } else { "FAIL" },
        final_next_action,
        outcome.kernel_verdict.stalled,
        outcome.claim_mismatches.len(),
    )];
    lines.extend(format_findings(&findings));
    emit_output(&report, args.common.as_json, &lines.join("\n"));
    exit_code
}
