//! Global PR-based Git delivery workflow engine backed by the Lean 4 decision kernel.
//!
//! Observes Git branch/remote/cleanliness state, revision-pinned Birkin receipts, and
//! GitHub Pull Request status (`gh pr list`), then delegates all commit, push, and
//! completion admission verdicts to `BirkinSpec.DeliveryWorkflow` (`op: "delivery_admit"`).

use crate::config_utils::load_policy;
use crate::constants::default_hermes_home;
use crate::lean_kernel::{invoke_kernel_raw, parse_verdict, KernelVerdict};
use crate::ledger::verify_receipts_for_current_state;
use crate::models::RuntimePolicy;
use crate::project_models::ProjectSpec;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelDeliveryRequest {
    pub action: String,
    pub pr_required: bool,
    pub is_protected_branch: bool,
    pub is_feature_branch: bool,
    pub has_remote: bool,
    pub has_commits: bool,
    pub is_merge_commit: bool,
    pub clean_tree: bool,
    pub receipts_verified: bool,
    pub remote_head_matches: bool,
    pub pr_exists: bool,
    pub pr_head_matches: bool,
    pub merged_via_pr: bool,
}

#[derive(Debug, Clone)]
pub struct DeliveryEvaluation {
    pub request: KernelDeliveryRequest,
    pub verdict: KernelVerdict,
    pub current_branch: Option<String>,
    pub target_branch: Option<String>,
    pub head_sha: Option<String>,
    pub pr_url: Option<String>,
    pub missing_receipts: Vec<String>,
}

/// Evaluate delivery admission directly via the Lean 4 decision kernel.
pub fn eval_delivery(req: &KernelDeliveryRequest) -> Result<KernelVerdict, String> {
    let payload = json!({
        "op": "delivery_admit",
        "action": req.action,
        "pr_required": req.pr_required,
        "is_protected_branch": req.is_protected_branch,
        "is_feature_branch": req.is_feature_branch,
        "has_remote": req.has_remote,
        "has_commits": req.has_commits,
        "is_merge_commit": req.is_merge_commit,
        "clean_tree": req.clean_tree,
        "receipts_verified": req.receipts_verified,
        "remote_head_matches": req.remote_head_matches,
        "pr_exists": req.pr_exists,
        "pr_head_matches": req.pr_head_matches,
        "merged_via_pr": req.merged_via_pr,
    });
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    parse_verdict(&bin, &resp)
}

pub fn load_effective_global_policy(policy_override: Option<&Path>) -> Result<RuntimePolicy, String> {
    let path = match policy_override {
        Some(p) => Some(p.to_path_buf()),
        None => {
            let candidate = env::var("BIRKIN_POLICY_PATH")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| default_hermes_home().join("birkin-policy.yaml"));
            if candidate.is_file() {
                Some(candidate)
            } else {
                None
            }
        }
    };
    match path {
        Some(p) => load_policy(&p),
        None => Ok(RuntimePolicy::default()),
    }
}

/// Global policy dominates per-repo opt-out: once global `require_pr_workflow` is true,
/// repositories cannot silently downgrade to `direct_allowed`.
pub fn resolve_delivery_policy(
    spec: &ProjectSpec,
    policy_override: Option<&Path>,
) -> Result<(bool, Vec<String>), String> {
    let policy = load_effective_global_policy(policy_override)?;
    let global_req = policy.runtime_guards.require_pr_workflow;
    let repo_req = spec.workflow.delivery_mode.as_deref() == Some("pr_required")
        || spec.workflow.contract_enabled("delivery");
    let pr_required = global_req || repo_req;

    let mut protected: BTreeSet<String> = policy
        .runtime_guards
        .protected_branches
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    for b in &spec.workflow.protected_branches {
        let trimmed = b.trim();
        if !trimmed.is_empty() {
            protected.insert(trimmed.to_string());
        }
    }
    if protected.is_empty() {
        protected.insert("main".into());
        protected.insert("master".into());
    }
    Ok((pr_required, protected.into_iter().collect()))
}

fn run_git(repo_root: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .current_dir(repo_root)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn current_git_branch(repo_root: &Path) -> Option<String> {
    run_git(repo_root, &["symbolic-ref", "--short", "HEAD"]).filter(|s| !s.is_empty())
}

pub fn is_branch_protected(branch: &str, protected: &[String]) -> bool {
    let b = branch.trim().strip_prefix("refs/heads/").unwrap_or(branch.trim());
    protected.iter().any(|p| p == b)
}

fn repo_has_remote(repo_root: &Path) -> bool {
    run_git(repo_root, &["remote"]).is_some_and(|s| !s.trim().is_empty())
}

fn repo_head_sha(repo_root: &Path) -> Option<String> {
    run_git(repo_root, &["rev-parse", "--verify", "HEAD"]).filter(|s| !s.is_empty())
}

fn repo_is_merge_in_progress(repo_root: &Path) -> bool {
    let Some(git_dir) = run_git(repo_root, &["rev-parse", "--git-dir"]) else {
        return false;
    };
    let dir = PathBuf::from(&git_dir);
    let abs = if dir.is_absolute() {
        dir
    } else {
        repo_root.join(dir)
    };
    abs.join("MERGE_HEAD").is_file()
}

fn repo_is_clean(repo_root: &Path) -> bool {
    run_git(repo_root, &["status", "--porcelain"]).is_some_and(|s| s.trim().is_empty())
}

fn spec_has_declared_proofs(spec: &ProjectSpec) -> bool {
    let has_arch = spec.proofs.prove_architecture
        && (!spec.architecture.layers.is_empty()
            || !spec.architecture.forbidden_imports.is_empty());
    has_arch
        || !spec.proofs.state_machines.is_empty()
        || !spec.proofs.policies.is_empty()
        || !spec.proofs.lean_projects.is_empty()
        || spec.proofs.ui_uniformity.is_some()
        || spec.proofs.data_relations.is_some()
}

fn check_receipts(repo_root: &Path, spec: &ProjectSpec, require_clean: bool) -> (bool, Vec<String>) {
    let mut reqs = vec!["check".to_string(), "verify".to_string()];
    if spec_has_declared_proofs(spec) {
        reqs.push("prove".to_string());
    }
    let res = verify_receipts_for_current_state(repo_root, spec, &reqs, require_clean);
    let ok = res["status"] == "PASS";
    let missing = res["missing"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();
    (ok, missing)
}

fn remote_branch_matches_head(repo_root: &Path, branch: &str, head_sha: &str) -> bool {
    let ref_spec = format!("refs/heads/{branch}");
    let Some(out) = run_git(repo_root, &["ls-remote", "origin", &ref_spec]) else {
        return false;
    };
    out.lines()
        .filter_map(|line| line.split_whitespace().next())
        .any(|sha| sha == head_sha)
}

fn query_github_pr_status(
    repo_root: &Path,
    branch: &str,
    head_sha: &str,
    is_protected: bool,
) -> (bool, bool, bool, Option<String>) {
    if !is_protected {
        let out = Command::new("gh")
            .current_dir(repo_root)
            .args([
                "pr",
                "list",
                "--head",
                branch,
                "--state",
                "all",
                "--limit",
                "10",
                "--json",
                "number,state,headRefOid,url",
            ])
            .output();
        if let Ok(o) = out {
            if o.status.success() {
                if let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(&o.stdout) {
                    if let Some(exact) = items
                        .iter()
                        .find(|it| it.get("headRefOid").and_then(Value::as_str) == Some(head_sha))
                    {
                        let state = exact.get("state").and_then(Value::as_str).unwrap_or("");
                        let url = exact.get("url").and_then(Value::as_str).map(ToOwned::to_owned);
                        return (true, true, state.eq_ignore_ascii_case("MERGED"), url);
                    }
                    if let Some(first) = items.first() {
                        let url = first.get("url").and_then(Value::as_str).map(ToOwned::to_owned);
                        return (true, false, false, url);
                    }
                }
            }
        }
        return (false, false, false, None);
    }

    let out = Command::new("gh")
        .current_dir(repo_root)
        .args([
            "pr",
            "list",
            "--state",
            "merged",
            "--search",
            head_sha,
            "--limit",
            "5",
            "--json",
            "number,mergeCommit,headRefOid,url",
        ])
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            if let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(&o.stdout) {
                for it in &items {
                    let merge_oid = it
                        .get("mergeCommit")
                        .and_then(|mc| mc.get("oid"))
                        .and_then(Value::as_str);
                    let head_oid = it.get("headRefOid").and_then(Value::as_str);
                    if merge_oid == Some(head_sha) || head_oid == Some(head_sha) {
                        let url = it.get("url").and_then(Value::as_str).map(ToOwned::to_owned);
                        return (true, true, true, url);
                    }
                }
            }
        }
    }
    (false, false, false, None)
}

/// Evaluate Git commit delivery admission (`action = "commit"`).
pub fn evaluate_delivery_commit(
    repo_root: &Path,
    spec: &ProjectSpec,
    policy_override: Option<&Path>,
) -> Result<DeliveryEvaluation, String> {
    let (pr_required, protected) = resolve_delivery_policy(spec, policy_override)?;
    let branch = current_git_branch(repo_root);
    let head = repo_head_sha(repo_root);
    let is_protected = branch
        .as_deref()
        .is_some_and(|b| is_branch_protected(b, &protected));
    let is_feature = branch.is_some() && !is_protected;

    let req = KernelDeliveryRequest {
        action: "commit".into(),
        pr_required,
        is_protected_branch: is_protected,
        is_feature_branch: is_feature,
        has_remote: repo_has_remote(repo_root),
        has_commits: head.is_some(),
        is_merge_commit: repo_is_merge_in_progress(repo_root),
        clean_tree: false,
        receipts_verified: true,
        remote_head_matches: false,
        pr_exists: false,
        pr_head_matches: false,
        merged_via_pr: false,
    };
    let verdict = eval_delivery(&req)?;
    Ok(DeliveryEvaluation {
        request: req,
        verdict,
        current_branch: branch.clone(),
        target_branch: branch,
        head_sha: head,
        pr_url: None,
        missing_receipts: Vec::new(),
    })
}

/// Parse pushed target branch names from Git `pre-push` stdin lines.
/// Lines have format: `<local_ref> <local_sha> <remote_ref> <remote_sha>`.
pub fn parse_pre_push_target_branches(stdin_text: &str) -> Vec<String> {
    let mut targets = Vec::new();
    for line in stdin_text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 {
            let remote_ref = cols[2];
            if let Some(branch) = remote_ref.strip_prefix("refs/heads/") {
                targets.push(branch.to_string());
            }
        }
    }
    targets
}

/// Evaluate Git push delivery admission (`action = "push"`).
pub fn evaluate_delivery_push(
    repo_root: &Path,
    spec: &ProjectSpec,
    target_branches: &[String],
    policy_override: Option<&Path>,
) -> Result<DeliveryEvaluation, String> {
    let (pr_required, protected) = resolve_delivery_policy(spec, policy_override)?;
    let current = current_git_branch(repo_root);
    let head = repo_head_sha(repo_root);
    let effective_targets: Vec<String> = if target_branches.is_empty() {
        current.clone().into_iter().collect()
    } else {
        target_branches.to_vec()
    };
    let protected_hit = effective_targets
        .iter()
        .find(|b| is_branch_protected(b, &protected))
        .cloned();
    let is_protected = protected_hit.is_some();
    let is_feature = !effective_targets.is_empty() && !is_protected;
    let (receipts_ok, missing_receipts) = check_receipts(repo_root, spec, false);

    let req = KernelDeliveryRequest {
        action: "push".into(),
        pr_required,
        is_protected_branch: is_protected,
        is_feature_branch: is_feature,
        has_remote: repo_has_remote(repo_root),
        has_commits: head.is_some(),
        is_merge_commit: false,
        clean_tree: repo_is_clean(repo_root),
        receipts_verified: receipts_ok,
        remote_head_matches: false,
        pr_exists: false,
        pr_head_matches: false,
        merged_via_pr: false,
    };
    let verdict = eval_delivery(&req)?;
    Ok(DeliveryEvaluation {
        request: req,
        verdict,
        current_branch: current,
        target_branch: protected_hit.or_else(|| effective_targets.first().cloned()),
        head_sha: head,
        pr_url: None,
        missing_receipts,
    })
}

/// Evaluate completion / PR delivery admission (`action = "complete"`).
pub fn evaluate_delivery_complete(
    repo_root: &Path,
    spec: &ProjectSpec,
    policy_override: Option<&Path>,
    check_remote_and_pr: bool,
) -> Result<DeliveryEvaluation, String> {
    let (pr_required, protected) = resolve_delivery_policy(spec, policy_override)?;
    let branch = current_git_branch(repo_root);
    let head = repo_head_sha(repo_root);
    let has_remote = repo_has_remote(repo_root);
    let clean_tree = repo_is_clean(repo_root);
    let is_protected = branch
        .as_deref()
        .is_some_and(|b| is_branch_protected(b, &protected));
    let is_feature = branch.is_some() && !is_protected;
    let (receipts_ok, missing_receipts) = check_receipts(repo_root, spec, true);

    let mut remote_matches = false;
    let mut pr_exists = false;
    let mut pr_head_matches = false;
    let mut merged_via_pr = false;
    let mut pr_url = None;

    if pr_required && has_remote && check_remote_and_pr {
        if let (Some(b), Some(sha)) = (branch.as_deref(), head.as_deref()) {
            if !is_protected {
                remote_matches = remote_branch_matches_head(repo_root, b, sha);
            }
            let (pe, pm, mv, url) = query_github_pr_status(repo_root, b, sha, is_protected);
            pr_exists = pe;
            pr_head_matches = pm;
            merged_via_pr = mv;
            pr_url = url;
        }
    }

    let req = KernelDeliveryRequest {
        action: "complete".into(),
        pr_required,
        is_protected_branch: is_protected,
        is_feature_branch: is_feature,
        has_remote,
        has_commits: head.is_some(),
        is_merge_commit: false,
        clean_tree,
        receipts_verified: receipts_ok,
        remote_head_matches: remote_matches,
        pr_exists,
        pr_head_matches,
        merged_via_pr,
    };
    let verdict = eval_delivery(&req)?;
    Ok(DeliveryEvaluation {
        request: req,
        verdict,
        current_branch: branch.clone(),
        target_branch: branch,
        head_sha: head,
        pr_url,
        missing_receipts,
    })
}

const GIT_PRE_PUSH_MARKER: &str = "# birkin-managed-pre-push";

/// Install a managed Git `pre-push` hook invoking `birkin hook pre-push`.
pub fn install_git_pre_push_hook(repo_root: &Path) -> Result<Value, String> {
    let resolve = |args: &[&str]| -> Result<PathBuf, String> {
        let out = Command::new("git")
            .current_dir(repo_root)
            .args(["rev-parse", "--path-format=absolute"])
            .args(args)
            .output()
            .map_err(|e| format!("Failed resolving Git hook directory: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
        }
        let path = String::from_utf8(out.stdout).map_err(|e| e.to_string())?;
        Ok(PathBuf::from(path.trim_end_matches(['\r', '\n']))
            .components()
            .collect())
    };
    let hooks = resolve(&["--git-path", "hooks"])?;
    let standard = resolve(&["--git-common-dir"])?.join("hooks");
    let path = hooks.join("pre-push");
    let invocation = r#"birkin hook pre-push "$(git rev-parse --show-toplevel)" || exit $?"#;
    let manual = format!(
        "Git uses {}. Integrate `{invocation}` into the active pre-push hook.",
        path.display()
    );
    let same_hooks_dir = hooks.components().eq(standard.components());
    if !same_hooks_dir || hooks.is_symlink() || path.is_symlink() {
        return Err(manual);
    }
    std::fs::create_dir_all(&hooks).map_err(|e| format!("{}: {e}", hooks.display()))?;
    let managed = format!("#!/bin/sh\nset -eu\n{GIT_PRE_PUSH_MARKER}\n{invocation}\n");
    let status = match std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)
    {
        Ok(mut file) => {
            use std::io::Write;
            file.write_all(managed.as_bytes())
                .map_err(|e| format!("{}: {e}", path.display()))?;
            "created"
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let text = std::fs::read_to_string(&path).map_err(|_| manual.clone())?;
            if text != managed && !text.contains(GIT_PRE_PUSH_MARKER) {
                return Err(manual);
            }
            "already_installed"
        }
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&path)
            .map_err(|e| e.to_string())?
            .permissions();
        perms.set_mode(perms.mode() | 0o111);
        std::fs::set_permissions(&path, perms).map_err(|e| e.to_string())?;
    }
    Ok(json!({"target": "git-pre-push", "path": path, "status": status}))
}

/// Return pre-commit findings when direct commits to protected branches violate the delivery contract.
pub fn pre_commit_delivery_findings(
    repo_root: &Path,
    spec: &ProjectSpec,
) -> Vec<crate::project_models::ProjectFinding> {
    let mut findings = Vec::new();
    if let Ok(delivery) = evaluate_delivery_commit(repo_root, spec, None) {
        if !delivery.verdict.admitted {
            for reason in delivery.verdict.reasons {
                findings.push(crate::project_models::ProjectFinding {
                    rule: "DELIVERY_PROTECTED_COMMIT".into(),
                    category: "workflow".into(),
                    severity: "error".into(),
                    file: None,
                    line: None,
                    message: reason,
                    remediation: "Create a feature branch (`git checkout -b <type>/<topic>`) before committing, then push and open a Pull Request.".into(),
                    details: std::collections::BTreeMap::new(),
                });
            }
        }
    }
    findings
}
