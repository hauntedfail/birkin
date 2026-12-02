//! Regression tests (Part 1) for zero-trust worker evaluation hardening:
//! default persistent history, timeout enforcement, post-replay tree integrity,
//! `--path`/`--staged` scope integrity, `checkout_root`, empty claimed files, and `pass_condition`.

use birkin::ledger::git_revision_state;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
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

fn write_plan_ext(
    dir: &Path,
    allowed: &[&str],
    verify_cmds: &[(&str, &str)],
    checkout_root: Option<&str>,
) -> PathBuf {
    let plan_path = dir.join("plan.json");
    let verification: Vec<Value> = verify_cmds
        .iter()
        .map(|(m, e)| json!({"method": m, "expected": e}))
        .collect();
    let mut task = json!({
        "id": "T1",
        "title": "Update app.txt",
        "context": "Update src/app.txt",
        "expected_behavior": "src/app.txt passes checks",
        "status": "ready",
        "depends_on": [],
        "allowed_paths": allowed,
        "forbidden_paths": ["secrets/"],
        "acceptance": ["src/app.txt updated"],
        "verification": verification,
        "stop_conditions": ["Scope violation"],
        "owner": "implementer",
        "completion_evidence": []
    });
    if let Some(cr) = checkout_root {
        task["checkout_root"] = json!(cr);
    }
    let plan = json!({
        "version": 1,
        "intent": "implement",
        "outcome": "Update app.txt with verified checks",
        "non_goals": [],
        "constraints": [],
        "evidence": ["src/app.txt"],
        "questions": [],
        "tasks": [task]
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
fn omitting_history_still_persists_convergence_budget_across_runs() {
    let repo = init_demo_repo();
    let work = TempDir::new().unwrap();
    let ledger_dir = work.path().join("ledger");
    let plan = write_plan_ext(
        work.path(),
        &["src/app.txt"],
        &[("test -f src/missing.txt", "exit_code == 0")],
        None,
    );
    let digest = git_revision_state(repo.path(), None).tree_digest.unwrap();
    let handoff = work.path().join("h.json");
    fs::write(
        &handoff,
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
    let envs = [("BIRKIN_LEDGER_DIR", ledger_dir.to_str().unwrap())];

    let (_, b1) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan.to_str().unwrap(), "--task", "T1",
            "--handoff", handoff.to_str().unwrap(), "--max-attempts", "3",
            "--no-receipt", "--json",
        ],
        &envs,
    );
    assert_eq!(b1["attempt"], 1);
    assert_eq!(b1["next_action"], "retry_targeted");

    let (_, b2) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan.to_str().unwrap(), "--task", "T1",
            "--handoff", handoff.to_str().unwrap(), "--max-attempts", "3",
            "--no-receipt", "--json",
        ],
        &envs,
    );
    assert_eq!(b2["attempt"], 2);
    assert_eq!(b2["kernel_request"]["repeated_failure_signature"], true);
    assert_eq!(b2["next_action"], "pivot_diagnose");
}

#[test]
fn check_timeout_kills_hung_command_and_never_admits() {
    let repo = init_demo_repo();
    let work = TempDir::new().unwrap();
    let plan = write_plan_ext(
        work.path(),
        &["src/app.txt"],
        &[("test -f src/app.txt", "exit_code == 0")],
        None,
    );
    let digest = git_revision_state(repo.path(), None).tree_digest.unwrap();
    let handoff = work.path().join("h.json");
    fs::write(
        &handoff,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": digest,
            "claimed_status": "pass",
            "claimed_changed_files": ["src/app.txt"],
            "claimed_checks": [{"id": "slow-check", "exit_code": 0}]
        }))
        .unwrap(),
    )
    .unwrap();

    #[cfg(windows)]
    let hang_cmd = "ping -n 15 127.0.0.1 >nul";
    #[cfg(not(windows))]
    let hang_cmd = "sleep 15";

    let checks = work.path().join("checks.json");
    fs::write(
        &checks,
        serde_json::to_string_pretty(&json!({
            "checks": [{
                "id": "slow-check",
                "kind": "measured_command",
                "command": hang_cmd,
                "pass_condition": "exit_code == 0",
                "boundary": "Timeout test",
                "timeout_seconds": 1
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let history = work.path().join("hist.jsonl");
    let t0 = Instant::now();
    let (code, body) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan.to_str().unwrap(), "--task", "T1",
            "--handoff", handoff.to_str().unwrap(),
            "--checks", checks.to_str().unwrap(),
            "--history", history.to_str().unwrap(),
            "--no-receipt", "--json",
        ],
        &[],
    );
    assert!(
        t0.elapsed().as_secs() < 10,
        "timeout should terminate promptly, took {:?}",
        t0.elapsed()
    );
    assert_eq!(code, 1);
    assert_eq!(body["admitted"], false);
    assert_eq!(body["independent_observations"]["replayed_checks"][0]["timed_out"], true);
    assert_eq!(body["independent_observations"]["replayed_checks"][0]["passed"], false);
}

#[test]
fn replay_mutating_tree_is_caught_after_replay_and_rejected() {
    let repo = init_demo_repo();
    let work = TempDir::new().unwrap();
    #[cfg(windows)]
    let mutate_cmd = "echo mutated>> src\\side_effect.txt";
    #[cfg(not(windows))]
    let mutate_cmd = "echo mutated >> src/side_effect.txt";

    let plan = write_plan_ext(
        work.path(),
        &["src/app.txt"],
        &[(mutate_cmd, "exit_code == 0")],
        None,
    );
    let digest = git_revision_state(repo.path(), None).tree_digest.unwrap();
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
    let history = work.path().join("hist.jsonl");

    let (code, body) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan.to_str().unwrap(), "--task", "T1",
            "--handoff", handoff.to_str().unwrap(),
            "--history", history.to_str().unwrap(),
            "--no-receipt", "--json",
        ],
        &[],
    );
    assert_eq!(code, 1);
    assert_eq!(body["admitted"], false);
    assert_eq!(body["kernel_request"]["evidence_bound_to_tree"], false);
    assert_eq!(body["kernel_request"]["mutation_clean"], false);
    assert_eq!(body["kernel_request"]["scope_verified"], false);
}

#[test]
fn explicit_path_and_staged_cannot_hide_live_out_of_scope_changes() {
    let repo = init_demo_repo();
    let work = TempDir::new().unwrap();
    let plan = write_plan_ext(
        work.path(),
        &["src/app.txt"],
        &[("test -f src/app.txt", "exit_code == 0")],
        None,
    );
    git(repo.path(), &["add", "src/app.txt"]);
    fs::create_dir_all(repo.path().join("secrets")).unwrap();
    fs::write(repo.path().join("secrets/leak.txt"), "secret\n").unwrap();
    let digest = git_revision_state(repo.path(), None).tree_digest.unwrap();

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

    let (c1, b1) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan.to_str().unwrap(), "--task", "T1",
            "--path", "src/app.txt",
            "--handoff", handoff.to_str().unwrap(),
            "--history", work.path().join("h1.jsonl").to_str().unwrap(),
            "--no-receipt", "--json",
        ],
        &[],
    );
    assert_eq!(c1, 1);
    assert_eq!(b1["kernel_request"]["scope_verified"], false);

    let (c2, b2) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan.to_str().unwrap(), "--task", "T1",
            "--staged",
            "--handoff", handoff.to_str().unwrap(),
            "--history", work.path().join("h2.jsonl").to_str().unwrap(),
            "--no-receipt", "--json",
        ],
        &[],
    );
    assert_eq!(c2, 1);
    assert_eq!(b2["kernel_request"]["scope_verified"], false);

    // 3. Partially staged (`MM`) file: remove untracked secret, modify staged src/app.txt again -> MUST FAIL under --staged!
    fs::remove_dir_all(repo.path().join("secrets")).unwrap();
    fs::write(repo.path().join("src/app.txt"), "v3-unstaged\n").unwrap();
    let d3 = git_revision_state(repo.path(), None).tree_digest.unwrap();
    let h_mm = work.path().join("h_mm.json");
    fs::write(
        &h_mm,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": d3,
            "claimed_status": "pass",
            "claimed_changed_files": ["src/app.txt"],
            "claimed_checks": [{"id": "verify-1", "exit_code": 0}]
        }))
        .unwrap(),
    )
    .unwrap();
    let (c3, b3) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan.to_str().unwrap(), "--task", "T1",
            "--staged",
            "--handoff", h_mm.to_str().unwrap(),
            "--history", work.path().join("h3.jsonl").to_str().unwrap(),
            "--no-receipt", "--json",
        ],
        &[],
    );
    assert_eq!(c3, 1);
    assert_eq!(b3["kernel_request"]["scope_verified"], false);
}

#[test]
fn checkout_root_mismatch_and_empty_claimed_files_and_pass_conditions_enforced() {
    let repo = init_demo_repo();
    let other_dir = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();
    let digest = git_revision_state(repo.path(), None).tree_digest.unwrap();

    let plan_wrong_root = write_plan_ext(
        work.path(),
        &["src/app.txt"],
        &[("test -f src/app.txt", "exit_code == 0")],
        Some(other_dir.path().to_str().unwrap()),
    );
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
            "--plan", plan_wrong_root.to_str().unwrap(), "--task", "T1",
            "--handoff", ok_handoff.to_str().unwrap(),
            "--history", work.path().join("h_root.jsonl").to_str().unwrap(),
            "--no-receipt", "--json",
        ],
        &[],
    );
    assert_eq!(c1, 1);
    assert_eq!(b1["kernel_request"]["scope_verified"], false);

    let plan_ok = write_plan_ext(
        work.path(),
        &["src/app.txt"],
        &[("test -f src/app.txt", "exit_code == 0")],
        None,
    );
    let empty_files_handoff = work.path().join("empty_files.json");
    fs::write(
        &empty_files_handoff,
        serde_json::to_string_pretty(&json!({
            "task_id": "T1",
            "claimed_tree_digest": digest,
            "claimed_status": "pass",
            "claimed_checks": [{"id": "verify-1", "exit_code": 0}]
        }))
        .unwrap(),
    )
    .unwrap();
    let (c2, b2) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan_ok.to_str().unwrap(), "--task", "T1",
            "--handoff", empty_files_handoff.to_str().unwrap(),
            "--history", work.path().join("h_empty.jsonl").to_str().unwrap(),
            "--no-receipt", "--json",
        ],
        &[],
    );
    assert_eq!(c2, 1);
    assert_eq!(b2["kernel_request"]["worker_claims_match_observed"], false);

    let checks_exit1 = work.path().join("c_exit1.json");
    fs::write(
        &checks_exit1,
        serde_json::to_string_pretty(&json!({
            "checks": [{
                "id": "verify-1",
                "kind": "measured_command",
                "command": "test -f src/app.txt",
                "pass_condition": "exit_code == 1",
                "boundary": "Expect nonzero exit"
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let (c3, b3) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan_ok.to_str().unwrap(), "--task", "T1",
            "--handoff", ok_handoff.to_str().unwrap(),
            "--checks", checks_exit1.to_str().unwrap(),
            "--history", work.path().join("h_cond1.jsonl").to_str().unwrap(),
            "--no-receipt", "--json",
        ],
        &[],
    );
    assert_eq!(c3, 1);
    assert_eq!(b3["independent_observations"]["replayed_checks"][0]["passed"], false);

    let checks_prose = work.path().join("c_prose.json");
    fs::write(
        &checks_prose,
        serde_json::to_string_pretty(&json!({
            "checks": [{
                "id": "verify-1",
                "kind": "measured_command",
                "command": "test -f src/app.txt",
                "pass_condition": "all tests look green",
                "boundary": "Prose condition"
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let (c4, b4) = run_birkin_env(
        &[
            "unit", "evaluate", "--repo", repo.path().to_str().unwrap(),
            "--plan", plan_ok.to_str().unwrap(), "--task", "T1",
            "--handoff", ok_handoff.to_str().unwrap(),
            "--checks", checks_prose.to_str().unwrap(),
            "--history", work.path().join("h_prose.jsonl").to_str().unwrap(),
            "--no-receipt", "--json",
        ],
        &[],
    );
    assert_eq!(c4, 1);
    assert_eq!(b4["kernel_request"]["definitions_disclosed"], false);
}
