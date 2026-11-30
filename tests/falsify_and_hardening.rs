//! Positive and negative (Proof-of-Life) tests for:
//! - Audit false-PASS fix (`proofs.status == WARN` when 0 passing prove receipts)
//! - Unbound spec detection (`PROOF_UNBOUND_SPEC`, `PROOF_BINDING_MISSING`, `PROOF_PARITY_FAILED`)
//! - Native Rust mutation-testing gate (`birkin falsify` kill vs. vacuous survive)
//! - Pre-tool weakening guards (`.birkin/config.yaml` proof toggles and `.lean` shortcuts)
//! - Precompiled prelude `.olean` + content-addressed proof cache (`--no-cache` bypass)

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::falsify::run_falsify;
use birkin::guides::build_readiness_scorecard;
use birkin::hooks::render_hermes_plugin_init_py;
use birkin::ledger::{append_receipt, read_receipts, resolve_ledger_path};
use birkin::pre_tool_guard::evaluate_pre_tool_call;
use birkin::project_models::load_project_spec;
use birkin::prove::run_prove_with_options;
use serde_json::{json, Map};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn git_init_commit(root: &Path) {
    for args in [
        &["init", "-q"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false"])
            .args(args)
            .env("GIT_AUTHOR_NAME", "Birkin Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Birkin Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("git");
        assert!(out.status.success(), "git {args:?} failed");
    }
}

#[test]
fn audit_scorecard_never_reports_pass_with_zero_prove_receipts() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/core.py"), "X = 1\n").unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: audit-proof-check
  languages: [python]
architecture:
  layers:
    - name: core
      paths: ["src/core.py"]
      allowed_dependencies: []
proofs:
  prove_architecture: true
telemetry:
  enabled: true
  ledger_path: .birkin/ledger/test.jsonl
"#,
    )
    .unwrap();
    git_init_commit(root);

    let (spec, _) = load_project_spec(root, None).unwrap();
    let entries0 = read_receipts(&resolve_ledger_path(root, &spec));
    let sc0 = build_readiness_scorecard(root, &spec, &[], &[], &entries0);
    assert_eq!(sc0["proofs"]["passing_prove_receipts"], 0);
    assert_eq!(
        sc0["proofs"]["status"], "WARN",
        "must not report PASS with 0 prove receipts"
    );

    append_receipt(
        root,
        &spec,
        "prove",
        "cli",
        "PASS",
        EXIT_PASS,
        10,
        &[],
        &["src/core.py".into()],
        Map::new(),
    )
    .unwrap();
    let entries1 = read_receipts(&resolve_ledger_path(root, &spec));
    let sc1 = build_readiness_scorecard(root, &spec, &[], &[], &entries1);
    assert_eq!(sc1["proofs"]["passing_prove_receipts"], 1);
    assert_eq!(sc1["proofs"]["status"], "PASS");
}

#[test]
fn pre_tool_guard_blocks_proof_weakening_and_lean_shortcuts() {
    // Negative: weakening require_zero_sorry in .birkin/config.yaml
    let d1 = evaluate_pre_tool_call(
        "patch",
        &json!({
            "path": "/repo/.birkin/config.yaml",
            "new_string": "proofs:\n  require_zero_sorry: false\n"
        }),
        None,
        None,
        &[],
    );
    assert!(d1.is_blocked(), "must block require_zero_sorry: false");
    assert_eq!(d1.rule.as_deref(), Some("PRETOOL_BIRKIN_PROOF_WEAKENING"));

    // Negative: inserting sorry / native_decide / custom axiom into .lean
    for snippet in [
        "theorem t : True := by sorry\n",
        "theorem t : 1 = 1 := by native_decide\n",
        "axiom fake : False\n",
    ] {
        let d = evaluate_pre_tool_call(
            "write_file",
            &json!({ "path": "/repo/proofs/Spec.lean", "content": snippet }),
            None,
            None,
            &[],
        );
        assert!(d.is_blocked(), "must block Lean shortcut: {snippet}");
        assert_eq!(d.rule.as_deref(), Some("PRETOOL_LEAN_PROOF_SHORTCUT"));
    }

    // Positive: comments mentioning sorry/axiom in .lean are allowed
    let ok = evaluate_pre_tool_call(
        "write_file",
        &json!({
            "path": "/repo/proofs/Spec.lean",
            "content": "-- Zero sorry and no custom axiom allowed\ntheorem t : 1 + 1 = 2 := by decide\n"
        }),
        None,
        None,
        &[],
    );
    assert!(!ok.is_blocked(), "comment mentioning sorry should pass: {ok:?}");
}

#[test]
fn falsify_kills_real_mutants_and_catches_vacuous_tests() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::write(
        root.join("guard.py"),
        "def allow(url: str) -> bool:\n    return url.startswith('https://fantia.jp/')\n",
    )
    .unwrap();
    fs::write(
        root.join("test_strong.py"),
        "from guard import allow\nassert allow('https://fantia.jp/p') is True\nassert allow('http://fantia.jp/p') is False\n",
    )
    .unwrap();
    fs::write(root.join("test_vacuous.py"), "assert True\n").unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: falsify-demo
  languages: [python]
proofs:
  prove_architecture: false
  falsify:
    verify_cmd: "python3 test_strong.py"
    min_kill_rate_pct: 100
    targets:
      - id: weaken-https-to-http
        file: guard.py
        find: "https://fantia.jp/"
        replace: "http://fantia.jp/"
"#,
    )
    .unwrap();

    let (spec, _) = load_project_spec(root, None).unwrap();
    // Positive: strong test kills the mutant (100% kill rate)
    let strong = run_falsify(root, &spec, None, &[], 10, None, Some(30));
    assert_eq!(strong.exit_code, EXIT_PASS, "findings={:?}", strong.findings);
    assert_eq!(strong.killed, 1);
    assert_eq!(strong.survived, 0);
    assert_eq!(strong.kill_rate_pct, 100);

    // Negative (Proof-of-Life): vacuous test lets mutant survive -> FAIL
    let vacuous = run_falsify(root, &spec, Some("python3 test_vacuous.py"), &[], 10, None, Some(30));
    assert_eq!(vacuous.exit_code, EXIT_STATIC);
    assert_eq!(vacuous.survived, 1);
    assert!(vacuous
        .findings
        .iter()
        .any(|f| f.rule == "FALSIFY_MUTANT_SURVIVED"));
    // Verify live source file was never modified
    let live_src = fs::read_to_string(root.join("guard.py")).unwrap();
    assert!(live_src.contains("https://fantia.jp/"));
}

#[test]
fn prove_uses_precompiled_prelude_and_content_addressed_cache() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/a.py"), "A = 1\n").unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: cache-demo
  languages: [python]
architecture:
  layers:
    - name: core
      paths: ["src/a.py"]
      allowed_dependencies: []
proofs:
  prove_architecture: true
"#,
    )
    .unwrap();

    let (spec, _) = load_project_spec(root, None).unwrap();
    // Cold verify (--no-cache)
    let cold = run_prove_with_options(root, &spec, None, true, false);
    assert_eq!(cold.exit_code, EXIT_PASS, "cold findings={:?}", cold.findings);
    assert_eq!(cold.cache_hits, 0);

    // Warm verify: first populates cache, second hits cache
    let populate = run_prove_with_options(root, &spec, None, true, true);
    assert_eq!(populate.exit_code, EXIT_PASS);
    let warm = run_prove_with_options(root, &spec, None, true, true);
    assert_eq!(warm.exit_code, EXIT_PASS);
    assert!(warm.cache_hits >= 1, "expected proof cache hit on second run");
}

#[test]
fn hermes_plugin_pre_verify_handles_dirty_cwd_and_fail_closed_exceptions() {
    let rendered = render_hermes_plugin_init_py("/usr/local/bin/birkin");
    assert!(rendered.contains("git\", \"-C\", str(cwd_root), \"status\", \"--porcelain\""));
    assert!(rendered.contains("Birkin pre-complete hook failed"));
}
