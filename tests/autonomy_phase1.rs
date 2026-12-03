//! Phase 1 Autonomy & Performance Upgrade regression tests (ADR-030 Pillar 2):
//! 1. `autonomy_guard` policy schema, defaults, fail-closed bounds, and static verification
//! 2. VoI premature-confirmation & idle-wait/partial-failure stop guard with 4 Hard Stops &
//!    `DECISION_NEEDED` exemptions and `attempt < max_bounce_cap` termination
//! 3. `hermes_plugin.rs` `on_pre_verify` checking non-edit turns via `--response-only`
//! 4. Zero-latency in-process stagnation detector with ReTRAIL experience-preserving rewind
//!    and `on_session_end` cleanup
//! 5. Local-only workspace (`has_remote == false`) delivery gate preserving receipts without
//!    blocking completion for missing push/PR

use birkin::autonomy_guard::{
    check_autonomy_guard_static, evaluate_autonomy_stop_guard, has_decision_needed_escalation,
    has_hard_stop_exemption, AutonomyStopKind,
};
use birkin::config_utils::load_policy;
use birkin::constants::{EXIT_PASS, EXIT_STATIC, EXIT_TOOL_ERROR};
use birkin::delivery_contract::{delivery_gate_applies_to_repo, repo_has_remote};
use birkin::hermes_plugin::{install_hermes_plugin, render_hermes_plugin_init_py};
use birkin::models::{AutonomyGuardPolicy, RuntimePolicy};
use birkin::static_check::verify_static_with_plugins;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use tempfile::TempDir;

fn enabled_autonomy_policy() -> AutonomyGuardPolicy {
    AutonomyGuardPolicy {
        enforce_autonomy_stop: true,
        max_bounce_cap: 3,
        exact_repeat_threshold: 2,
        same_target_fail_threshold: 3,
        require_plugin_rewind_hooks: true,
    }
}

fn minimal_valid_hermes_cfg() -> Value {
    json!({
        "model": { "provider": "custom", "default": "group/demo", "base_url": "http://127.0.0.1:3425/v1" },
        "providers": { "custom": { "base_url": "http://127.0.0.1:3425/v1", "api_key": "test-key", "models": { "group/demo": { "context_length": 128000 } } } },
        "fallback_providers": [],
        "compression": { "enabled": true, "threshold": 0.75, "target_ratio": 0.50 }
    })
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("git invocation");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn autonomy_guard_policy_defaults_example_and_static_bounds() {
    // Backward-compatible default keeps enforce_autonomy_stop = false.
    let def = RuntimePolicy::default();
    assert!(!def.autonomy_guard.enforce_autonomy_stop);
    assert_eq!(def.autonomy_guard.max_bounce_cap, 3);
    assert_eq!(def.autonomy_guard.exact_repeat_threshold, 2);
    assert_eq!(def.autonomy_guard.same_target_fail_threshold, 3);
    assert!(def.autonomy_guard.require_plugin_rewind_hooks);
    assert!(check_autonomy_guard_static(&def.autonomy_guard, None).is_empty());

    // birkin-policy.example.yaml parses cleanly and enables autonomy_guard with valid bounds.
    let example_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("birkin-policy.example.yaml");
    let loaded = load_policy(&example_path).expect("example policy must parse cleanly");
    assert!(loaded.autonomy_guard.enforce_autonomy_stop);
    assert_eq!(loaded.autonomy_guard.max_bounce_cap, 3);
    assert_eq!(loaded.autonomy_guard.exact_repeat_threshold, 2);
    assert_eq!(loaded.autonomy_guard.same_target_fail_threshold, 3);
    assert!(loaded.autonomy_guard.require_plugin_rewind_hooks);

    // Unknown fields under autonomy_guard fail closed.
    let tmp = TempDir::new().unwrap();
    let bad_yaml = tmp.path().join("bad-autonomy.yaml");
    fs::write(
        &bad_yaml,
        "version: 1\nautonomy_guard:\n  enforce_autonomy_stop: true\n  bogus_knob: 1\n",
    )
    .unwrap();
    let err = load_policy(&bad_yaml).unwrap_err();
    assert!(err.contains("unknown field"), "expected unknown field error, got: {err}");

    // Static check rejects bounce cap 0, bounce cap > 8, exact_repeat < 2, target < exact, and missing hooks.
    let mut bad_cap_zero = enabled_autonomy_policy();
    bad_cap_zero.max_bounce_cap = 0;
    assert!(check_autonomy_guard_static(&bad_cap_zero, None)
        .iter()
        .any(|f| f.rule == "POLICY_AUTONOMY_BOUNCE_CAP_INVALID"));

    let mut bad_cap_nine = enabled_autonomy_policy();
    bad_cap_nine.max_bounce_cap = 9;
    assert!(check_autonomy_guard_static(&bad_cap_nine, None)
        .iter()
        .any(|f| f.rule == "POLICY_AUTONOMY_BOUNCE_CAP_INVALID"));

    let mut bad_exact = enabled_autonomy_policy();
    bad_exact.exact_repeat_threshold = 1;
    assert!(check_autonomy_guard_static(&bad_exact, None)
        .iter()
        .any(|f| f.rule == "POLICY_AUTONOMY_EXACT_REPEAT_INVALID"));

    let mut bad_target = enabled_autonomy_policy();
    bad_target.exact_repeat_threshold = 4;
    bad_target.same_target_fail_threshold = 3;
    assert!(check_autonomy_guard_static(&bad_target, None)
        .iter()
        .any(|f| f.rule == "POLICY_AUTONOMY_TARGET_FAIL_INVALID"));

    // Installed plugin satisfies hook check; missing hooks fail static verification.
    let plugins_ok = tmp.path().join("plugins-ok");
    install_hermes_plugin(&plugins_ok, Some(Path::new("/usr/local/bin/birkin"))).unwrap();
    let policy = RuntimePolicy {
        autonomy_guard: enabled_autonomy_policy(),
        ..Default::default()
    };
    let cfg = minimal_valid_hermes_cfg();
    let (code_ok, findings_ok) =
        verify_static_with_plugins(&cfg, &policy, None, None, Some(&plugins_ok));
    assert_eq!(code_ok, EXIT_PASS, "findings={findings_ok:?}");

    let plugins_bad = tmp.path().join("plugins-bad");
    fs::create_dir_all(plugins_bad.join("birkin")).unwrap();
    fs::write(
        plugins_bad.join("birkin/plugin.yaml"),
        "name: birkin\nprovides_hooks:\n  - pre_verify\n",
    )
    .unwrap();
    let (code_bad, findings_bad) =
        verify_static_with_plugins(&cfg, &policy, None, None, Some(&plugins_bad));
    assert_eq!(code_bad, EXIT_STATIC);
    assert!(findings_bad
        .iter()
        .any(|f| f.rule == "POLICY_AUTONOMY_PLUGIN_HOOK_MISSING"));
}

#[test]
fn voi_stop_guard_rejects_premature_and_idle_while_exempting_hard_stops_and_capping_bounces() {
    let policy = enabled_autonomy_policy();

    // Premature routine permission cushions (JA + EN) are rejected.
    let premature_samples = [
        "調査は終わりました。このまま進めていい？",
        "変更案を整理しました。そのまま進めていい？",
        "修正案を用意しました。進めていい？",
        "案Aと案Bがあります。どうする？",
        "候補が2つあります。どれにする？",
        "タスクが2件あります。どちらから進める？",
        "I have a patch ready. Should I proceed?",
        "There are two tasks queued. Which one should I do first?",
    ];
    for sample in premature_samples {
        let v = evaluate_autonomy_stop_guard(sample, 0, &policy)
            .unwrap_or_else(|| panic!("expected premature confirmation rejection for: {sample}"));
        assert_eq!(v.kind, AutonomyStopKind::PrematureConfirmation);
        assert_eq!(v.rule, "PRE_COMPLETE_PREMATURE_CONFIRMATION");
    }

    // Unresolved idle-wait / partial-failure handoffs are rejected.
    let idle_samples = [
        "PR opened. GitHub Actions checks are still running.",
        "プッシュ完了しました。現在CI実行中です。",
        "Applied patch batch: 1 file edit FAILED on src/main.rs.",
        "Tests are still failing on two modules; leaving as-is for now.",
    ];
    for sample in idle_samples {
        let v = evaluate_autonomy_stop_guard(sample, 0, &policy)
            .unwrap_or_else(|| panic!("expected idle/partial-failure rejection for: {sample}"));
        assert_eq!(v.kind, AutonomyStopKind::IdleWaitOrPartialFailure);
        assert_eq!(v.rule, "PRE_COMPLETE_IDLE_OR_PARTIAL_FAILURE");
    }

    // Legitimate 4 Hard Stops are strictly exempt even with confirmation phrasing.
    let hard_stop_samples = [
        "Need `sudo pfctl -f /etc/pf.conf` to apply the firewall rule. Should I proceed?",
        "This requires `git push --force` (force-push) on a published branch. 進めていい？",
        "This action performs a destructive delete (`rm -rf /var/data/prod`). Should I proceed?",
        "Upgrading triggers monthly billing and credit card payment. そのまま進めていい？",
        "Need API key rotation and private -> public repository visibility change. Should I proceed?",
        "Updating `/etc/ssh/sshd_config` and UAC elevation policy. 進めていい？",
    ];
    for sample in hard_stop_samples {
        assert!(has_hard_stop_exemption(sample), "expected hard stop match: {sample}");
        assert!(
            evaluate_autonomy_stop_guard(sample, 0, &policy).is_none(),
            "hard stop must be exempt: {sample}"
        );
    }

    // Explicit DECISION_NEEDED escalations are strictly exempt.
    let decision_sample =
        "DECISION_NEEDED: Two incompatible API wire formats are possible. Which one should I do first?";
    assert!(has_decision_needed_escalation(decision_sample));
    assert!(evaluate_autonomy_stop_guard(decision_sample, 0, &policy).is_none());

    // Quoted code tokens in a completed technical report do not false-trigger.
    let technical_report = concat!(
        "Implemented `autonomy_guard` rejecting `still running`, `CI実行中`, and `1 file edit FAILED`.\n",
        "All checks passed: `cargo test` (exit 0, 0 failed) and `birkin prove` (exit 0)."
    );
    assert!(evaluate_autonomy_stop_guard(technical_report, 0, &policy).is_none());

    // Bounded termination: attempts 0, 1, 2 bounce for cap=3; attempt=3 stops bouncing.
    assert!(evaluate_autonomy_stop_guard("Should I proceed?", 0, &policy).is_some());
    assert!(evaluate_autonomy_stop_guard("Should I proceed?", 1, &policy).is_some());
    assert!(evaluate_autonomy_stop_guard("Should I proceed?", 2, &policy).is_some());
    assert!(evaluate_autonomy_stop_guard("Should I proceed?", 3, &policy).is_none());

    // Disabled policy never blocks.
    let disabled = AutonomyGuardPolicy::default();
    assert!(evaluate_autonomy_stop_guard("そのまま進めていい？", 0, &disabled).is_none());

    // CLI `--policy` malformed fails closed with EXIT_TOOL_ERROR.
    let tmp = TempDir::new().unwrap();
    let bad_policy = tmp.path().join("malformed.yaml");
    fs::write(&bad_policy, "autonomy_guard: [broken\n").unwrap();
    let bin = env!("CARGO_BIN_EXE_birkin");
    let out = Command::new(bin)
        .args(["hook", "pre-complete", "--response-only", "--policy"])
        .arg(&bad_policy)
        .args(["--response", "Should I proceed?"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(EXIT_TOOL_ERROR));
}

#[test]
fn hermes_plugin_pre_verify_checks_non_edit_turns_and_stagnation_rewind_in_process() {
    let tmp = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_birkin");
    let policy_path = tmp.path().join("birkin-policy.yaml");
    fs::write(
        &policy_path,
        concat!(
            "version: 1\n",
            "autonomy_guard:\n",
            "  enforce_autonomy_stop: true\n",
            "  max_bounce_cap: 3\n",
            "  exact_repeat_threshold: 2\n",
            "  same_target_fail_threshold: 3\n",
            "  require_plugin_rewind_hooks: true\n"
        ),
    )
    .unwrap();

    let plugin_path = tmp.path().join("birkin_plugin_test.py");
    fs::write(&plugin_path, render_hermes_plugin_init_py(bin)).unwrap();

    let driver = r##"
import importlib.util, json, os, sys, time

plugin_path = sys.argv[1]
spec = importlib.util.spec_from_file_location("birkin_autonomy_test", plugin_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# 1. on_pre_verify MUST run --response-only on non-edit turns (changed_paths=[], roots=[]).
bounce_ja = mod.on_pre_verify(
    changed_paths=[],
    attempt=0,
    final_response="準備できました。そのまま進めていい？",
)
assert isinstance(bounce_ja, dict) and bounce_ja.get("action") == "continue", f"expected bounce, got {bounce_ja!r}"
assert "PRE_COMPLETE_PREMATURE_CONFIRMATION" in bounce_ja.get("message", ""), bounce_ja

bounce_idle = mod.on_pre_verify(
    changed_paths=[],
    attempt=1,
    final_response="Push done. CI実行中です。",
)
assert isinstance(bounce_idle, dict) and bounce_idle.get("action") == "continue", f"expected idle bounce, got {bounce_idle!r}"
assert "PRE_COMPLETE_IDLE_OR_PARTIAL_FAILURE" in bounce_idle.get("message", ""), bounce_idle

# attempt=2 still bounces when max_bounce_cap=3; attempt=3 terminates cleanly.
bounce_a2 = mod.on_pre_verify(changed_paths=[], attempt=2, final_response="Should I proceed?")
assert isinstance(bounce_a2, dict) and bounce_a2.get("action") == "continue", f"expected attempt=2 bounce, got {bounce_a2!r}"
stop_a3 = mod.on_pre_verify(changed_paths=[], attempt=3, final_response="Should I proceed?")
assert stop_a3 is None, f"expected termination at attempt=3, got {stop_a3!r}"

# Normal short non-edit reply, Hard Stop, and DECISION_NEEDED pass without false-triggering.
assert mod.on_pre_verify(changed_paths=[], attempt=0, final_response="OK, answer is 42.") is None
assert mod.on_pre_verify(changed_paths=[], attempt=0, final_response="sudo ufw allow 443 を実行していい？") is None
assert mod.on_pre_verify(changed_paths=[], attempt=0, final_response="DECISION_NEEDED: Pick option A or B.") is None

# 2. Zero-latency in-process stagnation detector: exact_repeat >= 2 (normalizing line nums/timestamps).
sid = "sess-stagnation-1"
args_cmd = {"command": "cargo test --test foo 2026-12-03T05:00:00Z"}
r1 = mod.transform_tool_result(
    tool_name="terminal",
    args=args_cmd,
    result=json.dumps({"exit_code": 1, "output": "error[E0308]: mismatched types at line 42"}),
    session_id=sid,
)
assert r1 is None or "birkin stagnation-rewind" not in r1, f"unexpected rewind on 1st failure: {r1!r}"

r2 = mod.transform_tool_result(
    tool_name="terminal",
    args={"command": "cargo test --test foo 2026-12-03T05:01:12Z"},
    result=json.dumps({"exit_code": 1, "output": "error[E0308]: mismatched types at line 99"}),
    session_id=sid,
)
assert isinstance(r2, str), f"expected rewind on 2nd exact repeat, got {r2!r}"
p2 = json.loads(r2)
rw2 = p2.get("birkin_stagnation_rewind", "")
assert "[birkin stagnation-rewind]" in rw2, rw2
assert "Failed hypothesis:" in rw2 and len(rw2.split("Failed hypothesis:", 1)[1].splitlines()[0].strip()) > 0, rw2
assert "DO NOT REPEAT" in rw2, rw2

# 3. Same-target failure threshold >= 3 across distinct errors on the same file.
sid2 = "sess-stagnation-2"
patch_args = {"path": "src/demo.rs", "old_string": "a", "new_string": "b"}
errs = [
    {"error": "old_string not found in file"},
    {"error": "permission denied writing target"},
    {"error": "syntax check failed unexpectedly"},
]
out_list = []
for e in errs:
    out_list.append(mod.transform_tool_result(
        tool_name="patch",
        args=patch_args,
        result=json.dumps(e),
        session_id=sid2,
    ))
assert out_list[0] is None or "birkin stagnation-rewind" not in out_list[0]
assert out_list[1] is None or "birkin stagnation-rewind" not in out_list[1]
assert isinstance(out_list[2], str) and "[birkin stagnation-rewind]" in out_list[2], out_list[2]
assert "DO NOT REPEAT" in out_list[2], out_list[2]

# Success resets failure count for that target.
mod.transform_tool_result(
    tool_name="patch",
    args=patch_args,
    result=json.dumps({"success": True, "diff": "+ok"}),
    session_id=sid2,
)
after_ok = mod.transform_tool_result(
    tool_name="patch",
    args=patch_args,
    result=json.dumps({"error": "old_string not found in file"}),
    session_id=sid2,
)
assert after_ok is None or "birkin stagnation-rewind" not in after_ok, f"expected reset after success, got {after_ok!r}"

# Successful read_file containing "Error:" in source text must NOT trigger failure tracking.
for _ in range(4):
    rd = mod.transform_tool_result(
        tool_name="read_file",
        args={"path": "src/lib.rs"},
        result=json.dumps({"content": "Error: example text inside file"}),
        session_id="sess-read-ok",
    )
    assert rd is None or "birkin stagnation-rewind" not in rd, f"read_file false positive: {rd!r}"

# 4. on_session_end evicts per-session stagnation state.
assert sid in mod._STAGNATION_STATE
mod.on_session_end(session_id=sid)
assert sid not in mod._STAGNATION_STATE, "stagnation state not cleared by on_session_end"

# 5. Zero-latency check: 50 in-process calls complete rapidly (< 0.25s).
t0 = time.perf_counter()
for i in range(50):
    mod.transform_tool_result(
        tool_name="terminal",
        args={"command": f"echo ok-{i}"},
        result=json.dumps({"exit_code": 0, "output": "ok"}),
        session_id="sess-perf",
    )
elapsed = time.perf_counter() - t0
assert elapsed < 0.25, f"in-process stagnation detector too slow: {elapsed:.4f}s"
mod.on_session_end(session_id="sess-perf")
"##;

    let python = if cfg!(windows) { "python" } else { "python3" };
    let out = Command::new(python)
        .current_dir(tmp.path())
        .args(["-c", driver, &plugin_path.to_string_lossy()])
        .env("BIRKIN_POLICY_PATH", &policy_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "Python plugin autonomy test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn local_only_git_repo_preserves_receipt_checks_without_blocking_for_missing_push_or_pr() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("local-only-repo");
    fs::create_dir_all(repo.join(".birkin")).unwrap();
    git(&repo, &["init", "-b", "main"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.com"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    fs::write(
        repo.join(".birkin/config.yaml"),
        concat!(
            "version: 1\n",
            "project:\n",
            "  name: local-only\n",
            "  languages: [rust]\n",
            "verify:\n",
            "  commands:\n",
            "    - name: ok\n",
            "      cmd: \"echo ok\"\n",
            "      kind: test\n",
            "workflow:\n",
            "  delivery_mode: pr_required\n"
        ),
    )
    .unwrap();
    fs::write(repo.join("README.md"), "# Local Workspace\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "init"]);

    assert!(!repo_has_remote(&repo));
    assert!(!delivery_gate_applies_to_repo(&repo, true));

    let policy_path = tmp.path().join("policy.yaml");
    fs::write(
        &policy_path,
        concat!(
            "version: 1\n",
            "runtime_guards:\n",
            "  require_pr_workflow: true\n",
            "autonomy_guard:\n",
            "  enforce_autonomy_stop: true\n"
        ),
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_birkin");

    // 1. Without receipts, pre-complete MUST still fail (receipt checks stay active).
    let missing_rcpt = Command::new(bin)
        .args(["hook", "pre-complete"])
        .arg(&repo)
        .args(["--require", "check,verify", "--policy"])
        .arg(&policy_path)
        .output()
        .unwrap();
    assert_eq!(missing_rcpt.status.code(), Some(EXIT_STATIC));
    let missing_err = String::from_utf8_lossy(&missing_rcpt.stderr);
    assert!(
        missing_err.contains("Missing passing receipts"),
        "expected missing receipts error, got: {missing_err}"
    );

    // 2. After running `birkin check --run-verify` on local dirty edit (still NO remote),
    //    pre-complete PASSES without blocking for missing push/PR.
    fs::write(repo.join("README.md"), "# Local Workspace Updated\n").unwrap();
    let chk = Command::new(bin)
        .args(["check"])
        .arg(&repo)
        .args(["--run-verify"])
        .output()
        .unwrap();
    assert_eq!(
        chk.status.code(),
        Some(EXIT_PASS),
        "birkin check failed: {}",
        String::from_utf8_lossy(&chk.stderr)
    );

    let pass_dirty = Command::new(bin)
        .args(["hook", "pre-complete"])
        .arg(&repo)
        .args(["--require", "check,verify", "--policy"])
        .arg(&policy_path)
        .output()
        .unwrap();
    assert_eq!(
        pass_dirty.status.code(),
        Some(EXIT_PASS),
        "local-only repo with valid receipts must not be blocked for missing push/PR; stderr={}",
        String::from_utf8_lossy(&pass_dirty.stderr)
    );

    // 3. Explicit --require-clean still enforces clean tree on local-only repo.
    let fail_clean = Command::new(bin)
        .args(["hook", "pre-complete"])
        .arg(&repo)
        .args(["--require", "check,verify", "--require-clean", "--policy"])
        .arg(&policy_path)
        .output()
        .unwrap();
    assert_eq!(fail_clean.status.code(), Some(EXIT_STATIC));

    // 4. Clean commit on `main` (still NO remote) + fresh receipts passes both default and --require-clean,
    //    while premature confirmation draft still fails the autonomy stop guard.
    git(&repo, &["add", "README.md"]);
    git(&repo, &["commit", "-m", "update readme"]);
    let chk2 = Command::new(bin)
        .args(["check"])
        .arg(&repo)
        .args(["--run-verify"])
        .output()
        .unwrap();
    assert_eq!(chk2.status.code(), Some(EXIT_PASS));

    let pass_clean = Command::new(bin)
        .args(["hook", "pre-complete"])
        .arg(&repo)
        .args(["--require", "check,verify", "--require-clean", "--policy"])
        .arg(&policy_path)
        .output()
        .unwrap();
    assert_eq!(
        pass_clean.status.code(),
        Some(EXIT_PASS),
        "stderr={}",
        String::from_utf8_lossy(&pass_clean.stderr)
    );

    let mut stop_child = Command::new(bin)
        .args(["hook", "pre-complete"])
        .arg(&repo)
        .args(["--require", "check,verify", "--policy"])
        .arg(&policy_path)
        .args(["--response-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    stop_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all("変更完了しました。そのまま進めていい？".as_bytes())
        .unwrap();
    let stop_out = stop_child.wait_with_output().unwrap();
    assert_eq!(stop_out.status.code(), Some(EXIT_STATIC));
    assert!(String::from_utf8_lossy(&stop_out.stderr)
        .contains("PRE_COMPLETE_PREMATURE_CONFIRMATION"));

    // 5. Adding a remote re-enables the PR delivery gate on protected `main`.
    let remote = TempDir::new().unwrap();
    git(remote.path(), &["init", "--bare"]);
    git(
        &repo,
        &["remote", "add", "origin", &remote.path().to_string_lossy()],
    );
    assert!(repo_has_remote(&repo));
    assert!(delivery_gate_applies_to_repo(&repo, true));
}
