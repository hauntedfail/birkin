//! Regression tests (Part 2) for zero-trust worker evaluation hardening:
//! per-check receipt mode + claim comparison, trusted `review-closure-verify` review identities,
//! pre-replay budget exhaustion, concurrent slot serialization, check-set drift, and cert failure.

use birkin::lean_certify::CertificationOutcome;
use birkin::ledger::git_revision_state;
use birkin::unit_convergence::resolve_certified_verdict;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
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

fn write_plan_cmds(dir: &Path, verify_cmds: &[(&str, &str)]) -> PathBuf {
    let plan_path = dir.join("plan.json");
    let verification: Vec<Value> = verify_cmds
        .iter()
        .map(|(m, e)| json!({"method": m, "expected": e}))
        .collect();
    let plan = json!({
        "version": 1,
        "intent": "implement",
        "outcome": "Update app.txt with verified checks",
        "non_goals": [],
        "constraints": [],
        "evidence": ["src/app.txt"],
        "questions": [],
        "tasks": [{
            "id": "T1",
            "title": "Update app.txt",
            "context": "Update src/app.txt",
            "expected_behavior": "src/app.txt passes checks",
            "status": "ready",
            "depends_on": [],
            "allowed_paths": ["src/app.txt"],
            "forbidden_paths": ["secrets/"],
            "acceptance": ["src/app.txt updated"],
            "verification": verification,
            "stop_conditions": ["Scope violation"],
            "owner": "implementer",
            "completion_evidence": []
        }]
    });
    fs::write(&plan_path, serde_json::to_string_pretty(&plan).unwrap()).unwrap();
    plan_path
}

fn run_birkin_env(args: &[&str], envs: &[(&str, &str)]) -> (i32, Value) {
    let mut cmd = Command::new(birkin_bin());
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("failed running birkin binary");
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
fn receipt_mode_requires_per_check_mapping_and_compares_claims() {
    let repo = init_demo_repo();
    let work = TempDir::new().unwrap();
    let ledger_dir = work.path().join("ledger");
    let envs = [("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap())];

    let (chk_code, _) = run_birkin_env(
        &["check", repo.path().to_str().unwrap(), "--json"],
        &envs,
    );
    assert_eq!(chk_code, 0);

    let digest = git_revision_state(repo.path(), None).tree_digest.unwrap();
    let plan = write_plan_cmds(work.path(), &[("test -f src/app.txt", "exit_code == 0")]);
    let ok_handoff = work.path().join("ok.json");
    fs::write(
        &ok_handoff,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": digest,
            "claimed_status": "pass",
            "claimed_changed_files": ["src/app.txt"],
            "claimed_checks": [{"id": "verify-1", "exit_code": 0}]
        }))
        .unwrap(),
    )
    .unwrap();

    let (c1, b1) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan.to_str().unwrap(), "--task", "T1",
            "--handoff", ok_handoff.to_str().unwrap(),
            "--no-replay", "--required-receipt", "check",
            "--history", work.path().join("h1.jsonl").to_str().unwrap(),
            "--no-receipt", "--json",
        ],
        &envs,
    );
    assert_eq!(c1, 1);
    assert_eq!(b1["kernel_request"]["checks_replayed_by_orchestrator"], false);

    let mapped_checks = work.path().join("mapped.json");
    fs::write(
        &mapped_checks,
        serde_json::to_string_pretty(&json!({
            "checks": [{
                "id": "verify-1",
                "kind": "birkin_receipt",
                "command": "birkin check",
                "pass_condition": "exit_code == 0",
                "boundary": "Tree-bound birkin check receipt",
                "receipt_command": "check"
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let bad_claim = work.path().join("bad_claim.json");
    fs::write(
        &bad_claim,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": digest,
            "claimed_status": "fail",
            "claimed_changed_files": ["src/app.txt"],
            "claimed_checks": [{"id": "verify-1", "exit_code": 1}]
        }))
        .unwrap(),
    )
    .unwrap();
    let (c2, b2) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan.to_str().unwrap(), "--task", "T1",
            "--handoff", bad_claim.to_str().unwrap(),
            "--checks", mapped_checks.to_str().unwrap(),
            "--no-replay",
            "--history", work.path().join("h2.jsonl").to_str().unwrap(),
            "--no-receipt", "--json",
        ],
        &envs,
    );
    assert_eq!(c2, 1);
    assert_eq!(b2["kernel_request"]["worker_claims_match_observed"], false);

    let (c3, b3) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan.to_str().unwrap(), "--task", "T1",
            "--handoff", ok_handoff.to_str().unwrap(),
            "--checks", mapped_checks.to_str().unwrap(),
            "--no-replay",
            "--history", work.path().join("h3.jsonl").to_str().unwrap(),
            "--no-receipt", "--json",
        ],
        &envs,
    );
    assert_eq!(c3, 0, "mapped receipt check should pass: {b3}");
    assert_eq!(b3["admitted"], true);
}

#[test]
fn require_review_uses_review_closure_verify_receipt_and_trusted_identities() {
    let repo = init_demo_repo();
    let work = TempDir::new().unwrap();
    let ledger_dir = work.path().join("ledger");
    let envs = [("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap())];
    let plan = write_plan_cmds(work.path(), &[("test -f src/app.txt", "exit_code == 0")]);

    let rev_state = work.path().join("review_state.json");
    fs::write(
        &rev_state,
        serde_json::to_string_pretty(&json!({
            "reviewer_identity": "reviewer-alice",
            "request_re_review": false,
            "canonical_review_items": [{
                "item_key": "R1",
                "classification": "already_fixed",
                "replied": true,
                "reply_url": "https://github.com/example/repo/pull/1#discussion_r1",
                "resolved": true,
                "fix_verified": true
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let (rc_code, rc_body) = run_birkin_env(
        &[
            "review-closure", "verify", rev_state.to_str().unwrap(),
            "--repo", repo.path().to_str().unwrap(), "--json",
        ],
        &envs,
    );
    assert_eq!(rc_code, 0, "review-closure verify failed: {rc_body}");

    let digest = git_revision_state(repo.path(), None).tree_digest.unwrap();
    let handoff = work.path().join("h.json");
    fs::write(
        &handoff,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": digest,
            "claimed_status": "pass",
            "claimed_changed_files": ["src/app.txt"],
            "claimed_checks": [{"id": "verify-1", "exit_code": 0}],
            "worker_identity": "worker-bob",
            "reviewer_identity": "reviewer-alice"
        }))
        .unwrap(),
    )
    .unwrap();

    let (c1, b1) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan.to_str().unwrap(), "--task", "T1",
            "--handoff", handoff.to_str().unwrap(),
            "--require-review",
            "--history", work.path().join("h1.jsonl").to_str().unwrap(),
            "--no-receipt", "--json",
        ],
        &envs,
    );
    assert_eq!(c1, 1);
    assert_eq!(b1["kernel_request"]["independent_review_passed"], false);

    let (c2, b2) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan.to_str().unwrap(), "--task", "T1",
            "--handoff", handoff.to_str().unwrap(),
            "--require-review", "--worker-identity", "reviewer-alice",
            "--history", work.path().join("h2.jsonl").to_str().unwrap(),
            "--no-receipt", "--json",
        ],
        &envs,
    );
    assert_eq!(c2, 1);
    assert_eq!(b2["kernel_request"]["independent_review_passed"], false);

    let (c3, b3) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan.to_str().unwrap(), "--task", "T1",
            "--handoff", handoff.to_str().unwrap(),
            "--require-review", "--worker-identity", "worker-bob",
            "--history", work.path().join("h3.jsonl").to_str().unwrap(),
            "--no-receipt", "--json",
        ],
        &envs,
    );
    assert_eq!(c3, 0, "distinct trusted review should pass: {b3}");
    assert_eq!(b3["admitted"], true);

    // 4. Newer FAIL review receipt on the SAME tree must override the older PASS receipt!
    let fail_rev_state = work.path().join("review_fail.json");
    fs::write(
        &fail_rev_state,
        serde_json::to_string_pretty(&json!({
            "request_re_review": true,
            "canonical_review_items": [{
                "item_key": "R2",
                "classification": "must_fix",
                "replied": false,
                "resolved": false,
                "fix_verified": false
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let (rf_code, _) = run_birkin_env(
        &[
            "review-closure", "verify", fail_rev_state.to_str().unwrap(),
            "--reviewer-identity", "reviewer-alice",
            "--repo", repo.path().to_str().unwrap(), "--json",
        ],
        &envs,
    );
    assert_eq!(rf_code, 1);
    let (c4, b4) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan.to_str().unwrap(), "--task", "T1",
            "--handoff", handoff.to_str().unwrap(),
            "--require-review", "--worker-identity", "worker-bob",
            "--history", work.path().join("h4.jsonl").to_str().unwrap(),
            "--no-receipt", "--json",
        ],
        &envs,
    );
    assert_eq!(c4, 1);
    assert_eq!(b4["kernel_request"]["independent_review_passed"], false);
}

#[test]
fn exhausted_budget_skips_replay_and_concurrent_runs_allocate_final_slot_once() {
    let repo = init_demo_repo();
    let work = TempDir::new().unwrap();
    let digest = git_revision_state(repo.path(), None).tree_digest.unwrap();

    #[cfg(windows)]
    let marker_cmd = "echo ran> src\\should_not_run.txt";
    #[cfg(not(windows))]
    let marker_cmd = "touch src/should_not_run.txt";

    let plan_marker = write_plan_cmds(work.path(), &[(marker_cmd, "exit_code == 0")]);
    let hist_exhausted = work.path().join("exhausted.jsonl");
    let stub_rec = json!({
        "task_id": "T1", "attempt": 1, "tree_digest": digest,
        "observed_check_count": 1, "failed_check_count": 1,
        "failure_signature": "sig", "next_action": "retry_targeted",
        "admitted": false, "recorded_at": "2026-12-02T00:00:00Z"
    })
    .to_string();
    fs::write(&hist_exhausted, format!("{stub_rec}\n{stub_rec}\n{stub_rec}\n")).unwrap();

    let handoff = work.path().join("h.json");
    fs::write(
        &handoff,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": digest,
            "claimed_status": "pass",
            "claimed_changed_files": ["src/app.txt"],
            "claimed_checks": [{"id": "verify-1", "exit_code": 0}]
        }))
        .unwrap(),
    )
    .unwrap();
    let (c_ex, b_ex) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan_marker.to_str().unwrap(), "--task", "T1",
            "--handoff", handoff.to_str().unwrap(),
            "--history", hist_exhausted.to_str().unwrap(),
            "--max-attempts", "3", "--no-receipt", "--json",
        ],
        &[],
    );
    assert_eq!(c_ex, 1);
    assert_eq!(b_ex["attempt"], 4);
    assert_eq!(b_ex["next_action"], "stop_escalate");
    assert!(!repo.path().join("src/should_not_run.txt").exists());

    let plan_ok = write_plan_cmds(work.path(), &[("test -f src/app.txt", "exit_code == 0")]);
    let hist_conc = work.path().join("concurrent.jsonl");
    let hist_conc_str = hist_conc.to_string_lossy().into_owned();
    fs::write(&hist_conc, format!("{stub_rec}\n{stub_rec}\n")).unwrap();

    let repo_s = repo.path().to_string_lossy().into_owned();
    let plan_s = plan_ok.to_string_lossy().into_owned();
    let handoff_s = handoff.to_string_lossy().into_owned();
    let mut handles = Vec::new();
    for _ in 0..2 {
        let (rs, ps, hs, hist_s) = (
            repo_s.clone(),
            plan_s.clone(),
            handoff_s.clone(),
            hist_conc_str.clone(),
        );
        handles.push(thread::spawn(move || {
            run_birkin_env(
                &[
                    "unit", "evaluate", "--repo", &rs,
                    "--plan", &ps, "--task", "T1",
                    "--handoff", &hs, "--history", &hist_s,
                    "--allow-check-set-change",
                    "--max-attempts", "3", "--no-receipt", "--json",
                ],
                &[],
            )
        }));
    }
    let results: Vec<(i32, Value)> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let mut attempts: Vec<u64> = results
        .iter()
        .map(|(_, b)| b["attempt"].as_u64().unwrap())
        .collect();
    attempts.sort();
    assert_eq!(attempts, vec![3, 4], "final slot must be allocated once: {results:?}");
    let admitted_count = results.iter().filter(|(_, b)| b["admitted"] == true).count();
    assert_eq!(admitted_count, 1, "at most one concurrent run may accept slot 3");
}

#[test]
fn check_set_change_blocks_fake_progress_and_cert_failure_never_publishes_accept() {
    let repo = init_demo_repo();
    let work = TempDir::new().unwrap();
    let digest = git_revision_state(repo.path(), None).tree_digest.unwrap();
    let history = work.path().join("checkset.jsonl");

    let plan2 = write_plan_cmds(
        work.path(),
        &[
            ("test -f src/miss1.txt", "exit_code == 0"),
            ("test -f src/miss2.txt", "exit_code == 0"),
        ],
    );
    let h1 = work.path().join("h1.json");
    fs::write(
        &h1,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": digest,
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
    let (_, b1) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan2.to_str().unwrap(), "--task", "T1",
            "--handoff", h1.to_str().unwrap(), "--history", history.to_str().unwrap(),
            "--max-attempts", "3", "--no-receipt", "--json",
        ],
        &[],
    );
    assert_eq!(b1["attempt"], 1);
    assert_eq!(b1["next_action"], "retry_targeted");

    let plan1 = write_plan_cmds(work.path(), &[("test -f src/miss1.txt", "exit_code == 0")]);
    let h2 = work.path().join("h2.json");
    fs::write(
        &h2,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": digest,
            "claimed_status": "fail",
            "claimed_changed_files": ["src/app.txt"],
            "claimed_checks": [{"id": "verify-1", "exit_code": 1}]
        }))
        .unwrap(),
    )
    .unwrap();
    let (_, b2) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan1.to_str().unwrap(), "--task", "T1",
            "--handoff", h2.to_str().unwrap(), "--history", history.to_str().unwrap(),
            "--max-attempts", "3", "--no-receipt", "--json",
        ],
        &[],
    );
    assert_eq!(b2["attempt"], 2);
    assert_eq!(b2["kernel_request"]["check_set_changed"], true);
    assert_eq!(b2["next_action"], "pivot_diagnose");

    // Attempt 3: resubmitting the SAME unauthorized changed check set MUST STILL be rejected (baseline not poisoned!)
    let (_, b2_repeat) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan1.to_str().unwrap(), "--task", "T1",
            "--handoff", h2.to_str().unwrap(), "--history", history.to_str().unwrap(),
            "--max-attempts", "4", "--no-receipt", "--json",
        ],
        &[],
    );
    assert_eq!(b2_repeat["attempt"], 3);
    assert_eq!(b2_repeat["kernel_request"]["check_set_changed"], true);
    assert_eq!(b2_repeat["next_action"], "pivot_diagnose");

    let failed_cert = CertificationOutcome {
        certified: false,
        contract: "unit-convergence".into(),
        theorem: "certified".into(),
        proof_sha256: "abc".into(),
        kernel_axioms: vec![],
        elapsed_ms: 10,
        proof_path: None,
        lean_lib_dir: "/tmp".into(),
        detail: Some("axiom audit failed".into()),
    };
    let (adm1, act1, rsn1) = resolve_certified_verdict(true, "accept", 1, 3, Some(&failed_cert));
    assert!(!adm1);
    assert_eq!(act1, "pivot_diagnose");
    assert!(rsn1.unwrap().contains("UNIT_CERTIFICATION_FAILED"));

    let (adm3, act3, _) = resolve_certified_verdict(true, "accept", 3, 3, Some(&failed_cert));
    assert!(!adm3);
    assert_eq!(act3, "stop_escalate");

    let mut passed_cert = failed_cert;
    passed_cert.certified = true;
    let (adm_ok, act_ok, rsn_ok) = resolve_certified_verdict(true, "accept", 1, 3, Some(&passed_cert));
    assert!(adm_ok);
    assert_eq!(act_ok, "accept");
    assert!(rsn_ok.is_none());

    let err_hist = work.path().join("cert_err.jsonl");
    let plan_pass = write_plan_cmds(work.path(), &[("test -f src/app.txt", "exit_code == 0")]);
    let h_pass = work.path().join("h_pass.json");
    fs::write(
        &h_pass,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": digest,
            "claimed_status": "pass",
            "claimed_changed_files": ["src/app.txt"],
            "claimed_checks": [{"id": "verify-1", "exit_code": 0}]
        }))
        .unwrap(),
    )
    .unwrap();
    let (err_code, _) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan_pass.to_str().unwrap(), "--task", "T1",
            "--handoff", h_pass.to_str().unwrap(),
            "--history", err_hist.to_str().unwrap(),
            "--certify", "--no-receipt", "--json",
        ],
        &[("BIRKIN_LEAN_LIB", "/nonexistent/birkin/lean/lib")],
    );
    assert_eq!(err_code, 5);
    assert!(
        !err_hist.exists(),
        "tool error during --certify must not persist a bogus admitted history record"
    );
}
