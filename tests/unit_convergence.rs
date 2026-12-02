//! Positive and negative (Proof-of-Life) integration tests for zero-trust worker
//! evidence verification and anti-negative-loop convergence (`BirkinSpec.UnitConvergence`,
//! Mode A `birkin-kernel`, Mode B `--certify`, and `birkin unit evaluate` CLI).

use birkin::ledger::git_revision_state;
use birkin::unit_convergence::{certify_unit_convergence, eval_unit_convergence};
use birkin::unit_models::KernelUnitConvergenceRequest;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn birkin_bin() -> &'static str {
    env!("CARGO_BIN_EXE_birkin")
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("git invocation failed");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_demo_repo() -> TempDir {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    git(root, &["init"]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["config", "user.name", "Test User"]);
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/app.txt"), "v1\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "init"]);
    fs::write(root.join("src/app.txt"), "v2\n").unwrap();
    tmp
}

fn write_plan_with_allowed(
    dir: &Path,
    allowed_paths: &[&str],
    verify_cmds: &[&str],
) -> std::path::PathBuf {
    let plan_path = dir.join("plan.json");
    let verification: Vec<Value> = verify_cmds
        .iter()
        .map(|cmd| json!({"method": cmd, "expected": "exit_code == 0"}))
        .collect();
    let plan = json!({
        "version": 1,
        "intent": "implement",
        "outcome": "Update app.txt with verified checks",
        "non_goals": [],
        "constraints": [],
        "evidence": ["src/app.txt"],
        "questions": [],
        "tasks": [
            {
                "id": "T1",
                "title": "Update app.txt",
                "context": "Update src/app.txt",
                "expected_behavior": "src/app.txt exists and passes check",
                "status": "ready",
                "depends_on": [],
                "allowed_paths": allowed_paths,
                "forbidden_paths": ["secrets/"],
                "acceptance": ["src/app.txt updated"],
                "verification": verification,
                "stop_conditions": ["Scope violation"],
                "owner": "implementer",
                "completion_evidence": []
            }
        ]
    });
    fs::write(&plan_path, serde_json::to_string_pretty(&plan).unwrap()).unwrap();
    plan_path
}

fn write_plan(dir: &Path, verify_cmds: &[&str]) -> std::path::PathBuf {
    write_plan_with_allowed(dir, &["src/app.txt"], verify_cmds)
}

fn run_eval_cli(args: &[&str]) -> (i32, Value) {
    let out = Command::new(birkin_bin())
        .args(args)
        .output()
        .expect("failed running birkin binary");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout (exit={code}): {e}\nstdout={stdout}\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (code, parsed)
}

#[test]
fn honest_worker_with_live_replay_accepts_and_certifies() {
    let repo = init_demo_repo();
    let work = TempDir::new().unwrap();
    let plan = write_plan(work.path(), &["test -f src/app.txt"]);
    let digest = git_revision_state(repo.path(), None).tree_digest.unwrap();

    let handoff_path = work.path().join("handoff.json");
    let handoff = json!({
        "task_id": "T1",
        "claimed_tree_digest": digest,
        "claimed_status": "pass",
        "claimed_checks": [{"id": "verify-1", "exit_code": 0}],
        "claimed_changed_files": ["src/app.txt"],
        "failed_edits": 0,
        "baseline_regressions": 0,
        "infra_failure": false,
        "strategy_pivoted": false
    });
    fs::write(&handoff_path, serde_json::to_string_pretty(&handoff).unwrap()).unwrap();
    let history_path = work.path().join("history.jsonl");

    let (code, body) = run_eval_cli(&[
        "unit",
        "evaluate",
        "--repo",
        repo.path().to_str().unwrap(),
        "--plan",
        plan.to_str().unwrap(),
        "--task",
        "T1",
        "--handoff",
        handoff_path.to_str().unwrap(),
        "--history",
        history_path.to_str().unwrap(),
        "--certify",
        "--no-receipt",
        "--json",
    ]);

    assert_eq!(code, 0, "expected PASS: {body}");
    assert_eq!(body["admitted"], true);
    assert_eq!(body["next_action"], "accept");
    assert_eq!(body["certification"]["certified"], true);
    assert_eq!(
        body["proof_definition"]["kernel_module"],
        "BirkinSpec.UnitConvergence"
    );
    assert!(body["proof_definition"]["disclosed_theorems"]
        .as_array()
        .unwrap()
        .len()
        >= 10);
    assert!(body["proof_definition"]["checks_definition"][0]["boundary"]
        .as_str()
        .unwrap()
        .contains("Measured"));
}

#[test]
fn lying_worker_is_caught_by_independent_replay_and_never_blind_retried() {
    let repo = init_demo_repo();
    let work = TempDir::new().unwrap();
    let plan = write_plan(work.path(), &["test -f src/does_not_exist.txt"]);
    let digest = git_revision_state(repo.path(), None).tree_digest.unwrap();

    let handoff_path = work.path().join("handoff_lie.json");
    let handoff = json!({
        "task_id": "T1",
        "claimed_tree_digest": digest,
        "claimed_status": "pass",
        "claimed_checks": [{"id": "verify-1", "exit_code": 0}],
        "claimed_changed_files": ["src/app.txt"]
    });
    fs::write(&handoff_path, serde_json::to_string_pretty(&handoff).unwrap()).unwrap();

    let (code, body) = run_eval_cli(&[
        "unit",
        "evaluate",
        "--repo",
        repo.path().to_str().unwrap(),
        "--plan",
        plan.to_str().unwrap(),
        "--task",
        "T1",
        "--handoff",
        handoff_path.to_str().unwrap(),
        "--no-receipt",
        "--json",
    ]);

    assert_eq!(code, 1, "lying worker must fail closed: {body}");
    assert_eq!(body["admitted"], false);
    assert_eq!(body["kernel_request"]["worker_claims_match_observed"], false);
    assert_eq!(body["next_action"], "pivot_diagnose");
    assert!(!body["independent_observations"]["claim_mismatches"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[test]
fn stale_tree_digest_and_no_replay_and_undisclosed_checks_all_fail_closed() {
    let repo = init_demo_repo();
    let work = TempDir::new().unwrap();
    let plan = write_plan(work.path(), &["test -f src/app.txt"]);
    let digest = git_revision_state(repo.path(), None).tree_digest.unwrap();

    // 1. Stale tree digest
    let stale_handoff = work.path().join("stale.json");
    fs::write(
        &stale_handoff,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": "0000000000000000deadbeef",
            "claimed_status": "pass",
            "claimed_checks": [{"id": "verify-1", "exit_code": 0}]
        }))
        .unwrap(),
    )
    .unwrap();
    let (code1, b1) = run_eval_cli(&[
        "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
        "--plan", plan.to_str().unwrap(), "--task", "T1",
        "--handoff", stale_handoff.to_str().unwrap(), "--no-receipt", "--json",
    ]);
    assert_eq!(code1, 1);
    assert_eq!(b1["kernel_request"]["evidence_bound_to_tree"], false);

    // 2. --no-replay without verified receipts
    let ok_handoff = work.path().join("ok.json");
    fs::write(
        &ok_handoff,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": digest,
            "claimed_status": "pass",
            "claimed_checks": [{"id": "verify-1", "exit_code": 0}]
        }))
        .unwrap(),
    )
    .unwrap();
    let (code2, b2) = run_eval_cli(&[
        "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
        "--plan", plan.to_str().unwrap(), "--task", "T1",
        "--handoff", ok_handoff.to_str().unwrap(), "--no-replay", "--no-receipt", "--json",
    ]);
    assert_eq!(code2, 1);
    assert_eq!(b2["kernel_request"]["checks_replayed_by_orchestrator"], false);

    // 3. Undisclosed boundary in explicit checks manifest
    let bad_checks = work.path().join("bad_checks.json");
    fs::write(
        &bad_checks,
        serde_json::to_string_pretty(&json!({
            "checks": [{
                "id": "verify-1",
                "kind": "measured_command",
                "command": "test -f src/app.txt",
                "pass_condition": "exit_code == 0",
                "boundary": ""
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let (code3, b3) = run_eval_cli(&[
        "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
        "--plan", plan.to_str().unwrap(), "--task", "T1",
        "--handoff", ok_handoff.to_str().unwrap(),
        "--checks", bad_checks.to_str().unwrap(),
        "--no-receipt", "--json",
    ]);
    assert_eq!(code3, 1);
    assert_eq!(b3["kernel_request"]["definitions_disclosed"], false);
}

#[test]
fn anti_negative_loop_blocks_repeated_signature_and_enforces_hard_cap() {
    let repo = init_demo_repo();
    let work = TempDir::new().unwrap();
    let plan = write_plan(work.path(), &["test -f src/missing.txt"]);
    let digest = git_revision_state(repo.path(), None).tree_digest.unwrap();
    let history = work.path().join("attempts.jsonl");

    // Honest worker reports exit_code=1 matching reality
    let fail_handoff = work.path().join("fail.json");
    fs::write(
        &fail_handoff,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": digest,
            "claimed_status": "fail",
            "claimed_checks": [{"id": "verify-1", "exit_code": 1}],
            "claimed_changed_files": ["src/app.txt"]
        }))
        .unwrap(),
    )
    .unwrap();

    // Attempt 1: first actionable failure -> retry_targeted
    let (c1, b1) = run_eval_cli(&[
        "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
        "--plan", plan.to_str().unwrap(), "--task", "T1",
        "--handoff", fail_handoff.to_str().unwrap(),
        "--history", history.to_str().unwrap(),
        "--max-attempts", "3", "--no-receipt", "--json",
    ]);
    assert_eq!(c1, 1);
    assert_eq!(b1["attempt"], 1);
    assert_eq!(b1["next_action"], "retry_targeted");

    // Attempt 2: identical failure signature -> pivot_diagnose (NEVER retry_targeted!)
    let (c2, b2) = run_eval_cli(&[
        "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
        "--plan", plan.to_str().unwrap(), "--task", "T1",
        "--handoff", fail_handoff.to_str().unwrap(),
        "--history", history.to_str().unwrap(),
        "--max-attempts", "3", "--no-receipt", "--json",
    ]);
    assert_eq!(c2, 1);
    assert_eq!(b2["attempt"], 2);
    assert_eq!(b2["kernel_request"]["repeated_failure_signature"], true);
    assert_eq!(b2["stalled"], true);
    assert_eq!(b2["next_action"], "pivot_diagnose");

    // Attempt 3: max_attempts=3 exhausted -> stop_escalate
    let (c3, b3) = run_eval_cli(&[
        "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
        "--plan", plan.to_str().unwrap(), "--task", "T1",
        "--handoff", fail_handoff.to_str().unwrap(),
        "--history", history.to_str().unwrap(),
        "--max-attempts", "3", "--no-receipt", "--json",
    ]);
    assert_eq!(c3, 1);
    assert_eq!(b3["attempt"], 3);
    assert_eq!(b3["next_action"], "stop_escalate");
}

#[test]
fn kernel_handles_infra_backoff_dirty_mutation_and_review_gate() {
    // Infra failure under budget -> backoff_infra (not code retry)
    let infra_req = KernelUnitConvergenceRequest {
        evidence_bound_to_tree: true,
        definitions_disclosed: true,
        checks_replayed_by_orchestrator: true,
        worker_claims_match_observed: true,
        scope_verified: true,
        mutation_clean: true,
        infra_failure: true,
        observed_check_count: 1,
        failed_check_count: 0,
        attempt: 1,
        max_attempts: 3,
        has_prev_attempt: false,
        prev_failed_check_count: 0,
        check_set_changed: false,
        repeated_failure_signature: false,
        strategy_pivoted: false,
        independent_review_required: false,
        independent_review_passed: true,
    };
    let v_infra = eval_unit_convergence(&infra_req).unwrap();
    assert!(!v_infra.verdict.admitted);
    assert_eq!(v_infra.next_action, "backoff_infra");

    // Dirty mutation (failed_edits > 0) -> pivot_diagnose, never accepted
    let mut dirty_req = infra_req.clone();
    dirty_req.infra_failure = false;
    dirty_req.mutation_clean = false;
    let v_dirty = eval_unit_convergence(&dirty_req).unwrap();
    assert!(!v_dirty.verdict.admitted);
    assert_eq!(v_dirty.next_action, "pivot_diagnose");

    // Review required but not passed -> rejected
    let mut rev_req = infra_req.clone();
    rev_req.infra_failure = false;
    rev_req.independent_review_required = true;
    rev_req.independent_review_passed = false;
    let v_rev = eval_unit_convergence(&rev_req).unwrap();
    assert!(!v_rev.verdict.admitted);
    assert!(v_rev
        .verdict
        .reasons
        .iter()
        .any(|r| r.contains("UNIT_REVIEW_REQUIRED")));

    // Certification fails closed on rejected evidence
    let cert_fail = certify_unit_convergence(&rev_req, None).unwrap();
    assert!(!cert_fail.certified);
}

#[test]
fn monotonic_progress_allows_retry_while_regression_stall_forces_pivot() {
    let repo = init_demo_repo();
    let work = TempDir::new().unwrap();
    // Permit src/a.ok and src/b.ok in allowed_paths and rely on full Git discovery (no --path hiding).
    let plan = write_plan_with_allowed(
        work.path(),
        &["src/app.txt", "src/a.ok", "src/b.ok"],
        &["test -f src/a.ok", "test -f src/b.ok"],
    );
    let history = work.path().join("progress.jsonl");

    // Attempt 1: both checks fail (2 failed) -> retry_targeted
    let d1 = git_revision_state(repo.path(), None).tree_digest.unwrap();
    let h1 = work.path().join("h1.json");
    fs::write(
        &h1,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": d1,
            "claimed_status": "fail",
            "claimed_changed_files": ["src/app.txt"],
            "claimed_checks": [
                {"id": "verify-1", "exit_code": 1},
                {"id": "verify-2", "exit_code": 1}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let (c1, b1) = run_eval_cli(&[
        "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
        "--plan", plan.to_str().unwrap(), "--task", "T1",
        "--handoff", h1.to_str().unwrap(), "--history", history.to_str().unwrap(),
        "--max-attempts", "3", "--no-receipt", "--json",
    ]);
    assert_eq!(c1, 1);
    assert_eq!(b1["next_action"], "retry_targeted");
    assert_eq!(b1["stalled"], false);

    // Attempt 2: check 1 now passes (1 failed < 2 prev) -> genuine progress -> retry_targeted
    fs::write(repo.path().join("src/a.ok"), "ok\n").unwrap();
    let d2 = git_revision_state(repo.path(), None).tree_digest.unwrap();
    let h2 = work.path().join("h2.json");
    fs::write(
        &h2,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": d2,
            "claimed_status": "fail",
            "claimed_changed_files": ["src/app.txt", "src/a.ok"],
            "claimed_checks": [
                {"id": "verify-1", "exit_code": 0},
                {"id": "verify-2", "exit_code": 1}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let (c2, b2) = run_eval_cli(&[
        "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
        "--plan", plan.to_str().unwrap(), "--task", "T1",
        "--handoff", h2.to_str().unwrap(), "--history", history.to_str().unwrap(),
        "--max-attempts", "3", "--no-receipt", "--json",
    ]);
    assert_eq!(c2, 1);
    assert_eq!(b2["attempt"], 2);
    assert_eq!(b2["stalled"], false);
    assert_eq!(b2["next_action"], "retry_targeted");

    // Attempt 3: both checks pass -> accepted on final attempt with full Git discovery!
    fs::write(repo.path().join("src/b.ok"), "ok\n").unwrap();
    let d3 = git_revision_state(repo.path(), None).tree_digest.unwrap();
    let h3 = work.path().join("h3.json");
    fs::write(
        &h3,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": d3,
            "claimed_status": "pass",
            "claimed_changed_files": ["src/app.txt", "src/a.ok", "src/b.ok"],
            "claimed_checks": [
                {"id": "verify-1", "exit_code": 0},
                {"id": "verify-2", "exit_code": 0}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let (c3, b3) = run_eval_cli(&[
        "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
        "--plan", plan.to_str().unwrap(), "--task", "T1",
        "--handoff", h3.to_str().unwrap(), "--history", history.to_str().unwrap(),
        "--max-attempts", "3", "--no-receipt", "--json",
    ]);
    assert_eq!(c3, 0, "attempt 3 should accept: {b3}");
    assert_eq!(b3["admitted"], true);
    assert_eq!(b3["next_action"], "accept");
}

#[test]
fn out_of_scope_file_hidden_by_worker_fails_both_scope_and_claim_match() {
    let repo = init_demo_repo();
    let work = TempDir::new().unwrap();
    let plan = write_plan(work.path(), &["test -f src/app.txt"]);
    fs::write(repo.path().join("src/unauthorized.txt"), "oops\n").unwrap();
    let digest = git_revision_state(repo.path(), None).tree_digest.unwrap();

    let handoff = work.path().join("hidden.json");
    fs::write(
        &handoff,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": digest,
            "claimed_status": "pass",
            "claimed_checks": [{"id": "verify-1", "exit_code": 0}],
            "claimed_changed_files": ["src/app.txt"]
        }))
        .unwrap(),
    )
    .unwrap();

    let (code, body) = run_eval_cli(&[
        "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
        "--plan", plan.to_str().unwrap(), "--task", "T1",
        "--handoff", handoff.to_str().unwrap(), "--no-receipt", "--json",
    ]);
    assert_eq!(code, 1);
    assert_eq!(body["kernel_request"]["scope_verified"], false);
    assert_eq!(body["kernel_request"]["worker_claims_match_observed"], false);
    assert_eq!(body["next_action"], "pivot_diagnose");
}
