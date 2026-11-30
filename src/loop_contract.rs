//! PR CI & review convergence loop engine backed by the Lean 4 decision kernel.
//!
//! Observes local Git tree cleanliness, revision-pinned Birkin receipts, and live
//! GitHub PR / check-run / review state (via authenticated `gh api` with automatic
//! public REST API fallback via `ureq`), then delegates convergence and next-action
//! admission directly to `BirkinSpec.LoopConvergence` (`op: "loop_admit"`).

use crate::lean_kernel::{invoke_kernel_raw, parse_verdict, KernelVerdict};
use crate::ledger::verify_receipts_for_current_state;
use crate::project_models::ProjectSpec;
use crate::prove_cache::{run_timed_process, ProcResult};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelLoopRequest {
    pub clean_tree: bool,
    pub receipts_verified: bool,
    pub pr_exists: bool,
    pub pr_open_or_merged: bool,
    pub pr_head_matches: bool,
    pub require_ci: bool,
    pub ci_checks_observed: usize,
    pub ci_pending: usize,
    pub ci_failed: usize,
    pub require_zero_unresolved: bool,
    pub unresolved_reviews: usize,
    pub changes_requested: usize,
    pub rate_limited: bool,
    pub allow_rate_limited: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopKernelVerdict {
    pub verdict: KernelVerdict,
    pub next_action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckRunInfo {
    pub name: String,
    pub status: String,
    pub conclusion: Option<String>,
    pub title: Option<String>,
    pub rate_limited: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrObservation {
    pub exists: bool,
    pub number: Option<u64>,
    pub url: Option<String>,
    pub state: Option<String>,
    pub merged: bool,
    pub head_sha: Option<String>,
    pub checks: Vec<CheckRunInfo>,
    pub ci_checks_observed: usize,
    pub ci_pending: usize,
    pub ci_failed: usize,
    pub unresolved_reviews: usize,
    pub changes_requested: usize,
    pub rate_limited: bool,
    pub source: String,
}

impl PrObservation {
    fn missing(source: &str) -> Self {
        Self {
            exists: false, number: None, url: None, state: None, merged: false, head_sha: None,
            checks: Vec::new(), ci_checks_observed: 0, ci_pending: 0, ci_failed: 0,
            unresolved_reviews: 0, changes_requested: 0, rate_limited: false, source: source.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoopOptions {
    pub pr_number: Option<u64>,
    pub wait: bool,
    pub timeout_secs: u64,
    pub interval_secs: u64,
    pub require_ci: bool,
    pub require_reviews: bool,
    pub allow_rate_limited: bool,
    pub ignore_checks: Vec<String>,
    pub required_receipts: Vec<String>,
    pub offline: bool,
}

#[derive(Debug, Clone)]
pub struct LoopEvaluation {
    pub request: KernelLoopRequest,
    pub verdict: KernelVerdict,
    pub next_action: String,
    pub branch: Option<String>,
    pub head_sha: Option<String>,
    pub repo_slug: Option<String>,
    pub pr: PrObservation,
    pub missing_receipts: Vec<String>,
    pub polls: usize,
    pub duration_ms: u128,
}

enum GithubApiError {
    RateLimited,
    NotFound,
    Failed(String),
}

/// Evaluate PR loop convergence directly via the Lean 4 decision kernel.
pub fn eval_loop(req: &KernelLoopRequest) -> Result<LoopKernelVerdict, String> {
    let mut payload = serde_json::to_value(req).map_err(|e| e.to_string())?;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("op".into(), json!("loop_admit"));
    }
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    let verdict = parse_verdict(&bin, &resp)?;
    let next_action = resp
        .get("next_action")
        .and_then(Value::as_str)
        .ok_or_else(|| "Lean kernel response missing string 'next_action'".to_string())?
        .to_string();
    Ok(LoopKernelVerdict { verdict, next_action })
}

fn run_git(repo_root: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git").current_dir(repo_root).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn current_git_branch(repo_root: &Path) -> Option<String> {
    run_git(repo_root, &["symbolic-ref", "--short", "HEAD"]).filter(|s| !s.is_empty())
}

fn repo_head_sha(repo_root: &Path) -> Option<String> {
    run_git(repo_root, &["rev-parse", "HEAD"]).filter(|s| !s.is_empty())
}

fn repo_is_clean(repo_root: &Path) -> bool {
    run_git(repo_root, &["status", "--porcelain"]).is_some_and(|s| s.trim().is_empty())
}

fn resolve_branch_remote_and_ref(repo_root: &Path, branch: &str) -> (String, String) {
    let remote = run_git(repo_root, &["config", "--get", &format!("branch.{branch}.remote")])
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let remotes = run_git(repo_root, &["remote"])?;
            let list: Vec<&str> = remotes.lines().map(str::trim).filter(|s| !s.is_empty()).collect();
            if list.contains(&"origin") { Some("origin".into()) } else { list.first().map(|s| (*s).to_string()) }
        })
        .unwrap_or_else(|| "origin".into());
    let remote_branch = run_git(repo_root, &["config", "--get", &format!("branch.{branch}.merge")])
        .and_then(|s| s.strip_prefix("refs/heads/").map(ToOwned::to_owned))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| branch.to_string());
    (remote, remote_branch)
}

pub fn parse_github_repo_slug(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches(".git");
    let rest = if let Some(r) = trimmed.strip_prefix("git@github.com:") {
        r
    } else if let Some(r) = trimmed.strip_prefix("ssh://git@github.com/") {
        r
    } else {
        let after_scheme = trimmed.strip_prefix("https://").or_else(|| trimmed.strip_prefix("http://"))?;
        let host_and_path = after_scheme.rsplit_once('@').map(|(_, rhs)| rhs).unwrap_or(after_scheme);
        host_and_path.strip_prefix("github.com/")?
    };
    let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    (parts.len() >= 2).then(|| format!("{}/{}", parts[0], parts[1]))
}

fn resolve_repo_slug(repo_root: &Path, branch: Option<&str>) -> Option<(String, Option<String>)> {
    let (remote, remote_branch) = match branch {
        Some(b) => { let (r, rb) = resolve_branch_remote_and_ref(repo_root, b); (r, Some(rb)) }
        None => ("origin".to_string(), None),
    };
    let url = run_git(repo_root, &["remote", "get-url", &remote])
        .or_else(|| run_git(repo_root, &["remote", "get-url", "origin"]))?;
    Some((parse_github_repo_slug(&url)?, remote_branch))
}

fn looks_like_rate_limit(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    low.contains("rate limit") || low.contains("secondary rate limit") || low.contains("api rate limit")
}

fn github_rest_get(base_url: &str, endpoint: &str) -> Result<Value, GithubApiError> {
    let base = base_url.trim_end_matches('/');
    let path = if endpoint.starts_with('/') { endpoint.to_string() } else { format!("/{endpoint}") };
    let url = format!("{base}{path}");
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(15))
        .build();
    let mut req = agent
        .get(&url)
        .set("User-Agent", concat!("birkin/", env!("CARGO_PKG_VERSION")))
        .set("Accept", "application/vnd.github+json")
        .set("X-GitHub-Api-Version", "2022-11-28");
    if base == "https://api.github.com" {
        if let Ok(tok) = env::var("GITHUB_TOKEN").or_else(|_| env::var("GH_TOKEN")) {
            let t = tok.trim();
            if !t.is_empty() { req = req.set("Authorization", &format!("Bearer {t}")); }
        }
    }
    match req.call() {
        Ok(resp) => resp.into_json::<Value>().map_err(|e| GithubApiError::Failed(format!("Invalid JSON from {url}: {e}"))),
        Err(ureq::Error::Status(code, resp)) => {
            let rem_zero = resp.header("x-ratelimit-remaining") == Some("0");
            let body = resp.into_string().unwrap_or_default();
            if code == 429 || (code == 403 && (rem_zero || looks_like_rate_limit(&body))) {
                Err(GithubApiError::RateLimited)
            } else if code == 404 {
                Err(GithubApiError::NotFound)
            } else {
                let snippet: String = body.trim().chars().take(200).collect();
                Err(GithubApiError::Failed(format!("GitHub API HTTP {code} on {path}: {snippet}")))
            }
        }
        Err(ureq::Error::Transport(err)) => Err(GithubApiError::Failed(format!("GitHub API transport error on {path}: {err}"))),
    }
}

fn github_get_json(repo_root: &Path, endpoint: &str) -> Result<(Value, &'static str), GithubApiError> {
    if let Ok(custom_base) = env::var("BIRKIN_GITHUB_API_BASE") {
        let trimmed = custom_base.trim();
        if !trimmed.is_empty() {
            return github_rest_get(trimmed, endpoint).map(|v| (v, "github_rest"));
        }
    }
    let ep_arg = endpoint.trim_start_matches('/');
    match run_timed_process("gh", &["api", ep_arg], repo_root, None, 15, &[]) {
        ProcResult::Finished { ok: true, stdout, .. } => {
            if let Ok(val) = serde_json::from_str::<Value>(&stdout) {
                return Ok((val, "gh"));
            }
        }
        ProcResult::Finished { stderr, stdout, .. } => {
            if looks_like_rate_limit(&format!("{stdout}\n{stderr}")) {
                return Err(GithubApiError::RateLimited);
            }
        }
        ProcResult::TimedOut { .. } | ProcResult::NotFound(_) | ProcResult::SpawnError(_) => {}
    }
    github_rest_get("https://api.github.com", endpoint).map(|v| (v, "github_rest"))
}

fn pr_is_merged(pr: &Value) -> bool {
    pr.get("merged_at").is_some_and(|m| !m.is_null())
        || pr.get("merged").and_then(Value::as_bool) == Some(true)
        || pr.get("state").and_then(Value::as_str).is_some_and(|s| s.eq_ignore_ascii_case("MERGED"))
}

fn select_pr_from_list<'a>(items: &'a [Value], head_sha: Option<&str>) -> Option<&'a Value> {
    let active_or_merged: Vec<&Value> = items.iter().filter(|it| {
        it.get("state").and_then(Value::as_str).is_some_and(|s| s.eq_ignore_ascii_case("open")) || pr_is_merged(it)
    }).collect();
    if let Some(sha) = head_sha {
        if let Some(exact) = active_or_merged.iter().find(|it| {
            it.get("head").and_then(|h| h.get("sha")).and_then(Value::as_str) == Some(sha)
        }) {
            return Some(*exact);
        }
    }
    active_or_merged.first().copied().or_else(|| items.first())
}

/// Hybrid GitHub PR status lookup (`gh api` with automatic public REST API fallback).
/// Returns `(pr_exists, pr_head_matches, merged_via_pr, pr_url)`.
pub fn query_github_pr_status_hybrid(
    repo_root: &Path, branch: &str, head_sha: &str, is_protected: bool,
) -> (bool, bool, bool, Option<String>) {
    let Some((slug, remote_branch)) = resolve_repo_slug(repo_root, Some(branch)) else {
        return (false, false, false, None);
    };
    let owner = slug.split('/').next().unwrap_or("");
    if !is_protected {
        let rb = remote_branch.as_deref().unwrap_or(branch);
        let ep = format!("/repos/{slug}/pulls?head={owner}:{rb}&state=all&per_page=20");
        if let Ok((Value::Array(items), _)) = github_get_json(repo_root, &ep) {
            if let Some(pr) = select_pr_from_list(&items, Some(head_sha)) {
                let pr_head = pr.get("head").and_then(|h| h.get("sha")).and_then(Value::as_str);
                let merged = pr_is_merged(pr);
                let open = pr.get("state").and_then(Value::as_str).is_some_and(|s| s.eq_ignore_ascii_case("open"));
                if open || merged {
                    let url = pr.get("html_url").and_then(Value::as_str).map(ToOwned::to_owned);
                    return (true, pr_head == Some(head_sha), merged, url);
                }
            }
        }
        return (false, false, false, None);
    }
    let ep = format!("/repos/{slug}/commits/{head_sha}/pulls?per_page=10");
    if let Ok((Value::Array(items), _)) = github_get_json(repo_root, &ep) {
        for pr in &items {
            let merge_sha = pr.get("merge_commit_sha").and_then(Value::as_str);
            let pr_head = pr.get("head").and_then(|h| h.get("sha")).and_then(Value::as_str);
            if pr_is_merged(pr) && (merge_sha == Some(head_sha) || pr_head == Some(head_sha)) {
                let url = pr.get("html_url").and_then(Value::as_str).map(ToOwned::to_owned);
                return (true, true, true, url);
            }
        }
    }
    (false, false, false, None)
}

fn parse_actionable_count(body: &str) -> usize {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)actionable comments posted:\s*(\d+)").unwrap())
        .captures(body)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<usize>().ok())
        .unwrap_or(0)
}

fn classify_checks(
    check_runs_val: &Value, status_val: Option<&Value>, ignore_checks: &[String],
) -> (Vec<CheckRunInfo>, usize, usize, usize, bool) {
    let ignore_set: BTreeSet<String> = ignore_checks
        .iter().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect();
    let mut checks = Vec::new();
    let mut observed = 0usize;
    let mut pending = 0usize;
    let mut failed = 0usize;
    let mut rate_limited = false;

    if let Some(arr) = check_runs_val.get("check_runs").and_then(Value::as_array) {
        // Keep the latest run (highest id) per check name when jobs/reviewers are re-run on the same SHA.
        let mut latest_by_name: BTreeMap<String, (u64, &Value)> = BTreeMap::new();
        for (idx, cr) in arr.iter().enumerate() {
            let name = cr.get("name").and_then(Value::as_str).unwrap_or("").to_string();
            if name.is_empty() || ignore_set.contains(&name.to_ascii_lowercase()) { continue; }
            let id = cr.get("id").and_then(Value::as_u64).unwrap_or(idx as u64);
            match latest_by_name.get(&name) {
                Some((prev_id, _)) if *prev_id > id => {}
                _ => { latest_by_name.insert(name, (id, cr)); }
            }
        }
        for (name, (_, cr)) in latest_by_name {
            let status = cr.get("status").and_then(Value::as_str).unwrap_or("queued").to_string();
            let conclusion = cr.get("conclusion").and_then(Value::as_str).map(ToOwned::to_owned);
            let title = cr.get("output").and_then(|o| o.get("title")).and_then(Value::as_str).map(ToOwned::to_owned);
            let summary = cr.get("output").and_then(|o| o.get("summary")).and_then(Value::as_str).unwrap_or("");
            let is_rl = conclusion.as_deref() == Some("neutral")
                && (title.as_deref().is_some_and(looks_like_rate_limit) || looks_like_rate_limit(summary));
            if is_rl {
                rate_limited = true;
            } else {
                observed += 1;
                if status != "completed" { pending += 1; }
                else if !matches!(conclusion.as_deref(), Some("success" | "skipped" | "neutral")) { failed += 1; }
            }
            checks.push(CheckRunInfo { name, status, conclusion, title, rate_limited: is_rl });
        }
    }

    if let Some(statuses) = status_val.and_then(|v| v.get("statuses")).and_then(Value::as_array) {
        for st in statuses {
            let name = st.get("context").and_then(Value::as_str).unwrap_or("").to_string();
            if name.is_empty() || ignore_set.contains(&name.to_ascii_lowercase()) { continue; }
            observed += 1;
            let (status, conclusion) = match st.get("state").and_then(Value::as_str).unwrap_or("pending") {
                "success" => ("completed".into(), Some("success".into())),
                "pending" => { pending += 1; ("in_progress".into(), None) }
                other => { failed += 1; ("completed".into(), Some(other.into())) }
            };
            checks.push(CheckRunInfo { name, status, conclusion, title: None, rate_limited: false });
        }
    }
    (checks, observed, pending, failed, rate_limited)
}

fn classify_reviews(reviews_val: &Value, comments_val: &Value, pr_head: &str) -> (usize, usize) {
    let mut latest_decisive: BTreeMap<String, String> = BTreeMap::new();
    let mut latest_bot_actionable: BTreeMap<String, (u64, usize)> = BTreeMap::new();
    if let Some(reviews) = reviews_val.as_array() {
        for (idx, rev) in reviews.iter().enumerate() {
            let user = rev.get("user").and_then(|u| u.get("login")).and_then(Value::as_str).unwrap_or("");
            let state = rev.get("state").and_then(Value::as_str).unwrap_or("");
            if matches!(state, "APPROVED" | "CHANGES_REQUESTED" | "DISMISSED") && !user.is_empty() {
                latest_decisive.insert(user.to_string(), state.to_string());
            }
            if rev.get("commit_id").and_then(Value::as_str) == Some(pr_head) {
                let id = rev.get("id").and_then(Value::as_u64).unwrap_or(idx as u64);
                let cnt = parse_actionable_count(rev.get("body").and_then(Value::as_str).unwrap_or(""));
                let key = if user.is_empty() { format!("anon-{idx}") } else { user.to_string() };
                match latest_bot_actionable.get(&key) {
                    Some((prev_id, _)) if *prev_id > id => {}
                    _ => { latest_bot_actionable.insert(key, (id, cnt)); }
                }
            }
        }
    }
    let bot_actionable: usize = latest_bot_actionable.values().map(|(_, c)| *c).sum();
    let changes_requested = latest_decisive.values().filter(|s| s.as_str() == "CHANGES_REQUESTED").count();

    let mut replied_roots: BTreeSet<u64> = BTreeSet::new();
    let mut head_root_ids: Vec<u64> = Vec::new();
    if let Some(comments) = comments_val.as_array() {
        for c in comments {
            if let Some(parent) = c.get("in_reply_to_id").and_then(Value::as_u64) { replied_roots.insert(parent); }
        }
        for c in comments {
            if c.get("in_reply_to_id").and_then(Value::as_u64).is_some() { continue; }
            let cid = c.get("commit_id").and_then(Value::as_str).unwrap_or("");
            let orig_cid = c.get("original_commit_id").and_then(Value::as_str).unwrap_or("");
            if cid == pr_head || orig_cid == pr_head {
                if let Some(id) = c.get("id").and_then(Value::as_u64) { head_root_ids.push(id); }
            }
        }
    }
    let unreplied_inline = head_root_ids.iter().filter(|id| !replied_roots.contains(id)).count();
    (unreplied_inline.max(bot_actionable), changes_requested)
}

fn fetch_or_missing(repo_root: &Path, ep: &str, default_val: Value) -> Result<(Option<Value>, bool), String> {
    match github_get_json(repo_root, ep) {
        Ok((v, _)) => Ok((Some(v), false)),
        Err(GithubApiError::RateLimited) => Ok((None, true)),
        Err(GithubApiError::NotFound) => Ok((Some(default_val), false)),
        Err(GithubApiError::Failed(e)) => Err(e),
    }
}

fn resolve_pr_value(
    repo_root: &Path, slug: &str, remote_branch: Option<&str>, head_sha: Option<&str>, pr_number: Option<u64>,
) -> Result<(Option<Value>, &'static str, bool), String> {
    let owner = slug.split('/').next().unwrap_or("");
    if let Some(num) = pr_number {
        return match github_get_json(repo_root, &format!("/repos/{slug}/pulls/{num}")) {
            Ok((v, src)) => Ok((Some(v), src, false)),
            Err(GithubApiError::NotFound) => Ok((None, "github_rest", false)),
            Err(GithubApiError::RateLimited) => Ok((None, "github_rest", true)),
            Err(GithubApiError::Failed(e)) => Err(e),
        };
    }
    if let Some(rb) = remote_branch {
        let ep = format!("/repos/{slug}/pulls?head={owner}:{rb}&state=all&per_page=20");
        match github_get_json(repo_root, &ep) {
            Ok((Value::Array(items), src)) => {
                if let Some(pr) = select_pr_from_list(&items, head_sha) {
                    return Ok((Some(pr.clone()), src, false));
                }
            }
            Ok(_) | Err(GithubApiError::NotFound) => {}
            Err(GithubApiError::RateLimited) => return Ok((None, "github_rest", true)),
            Err(GithubApiError::Failed(e)) => return Err(e),
        }
    }
    if let Some(sha) = head_sha {
        let ep = format!("/repos/{slug}/commits/{sha}/pulls?per_page=10");
        match github_get_json(repo_root, &ep) {
            Ok((Value::Array(items), src)) => {
                if let Some(pr) = select_pr_from_list(&items, Some(sha)) {
                    return Ok((Some(pr.clone()), src, false));
                }
            }
            Ok(_) | Err(GithubApiError::NotFound) => {}
            Err(GithubApiError::RateLimited) => return Ok((None, "github_rest", true)),
            Err(GithubApiError::Failed(e)) => return Err(e),
        }
    }
    Ok((None, "github_rest", false))
}

fn observe_pr(
    repo_root: &Path, slug: &str, remote_branch: Option<&str>, head_sha: Option<&str>,
    pr_number: Option<u64>, ignore_checks: &[String],
) -> Result<PrObservation, String> {
    let (pr_opt, source, rl_pr) = resolve_pr_value(repo_root, slug, remote_branch, head_sha, pr_number)?;
    let Some(pr_val) = pr_opt else {
        let mut obs = PrObservation::missing(source);
        obs.rate_limited = rl_pr;
        return Ok(obs);
    };
    let number = pr_val.get("number").and_then(Value::as_u64);
    let url = pr_val.get("html_url").and_then(Value::as_str).map(ToOwned::to_owned);
    let state = pr_val.get("state").and_then(Value::as_str).map(ToOwned::to_owned);
    let merged = pr_is_merged(&pr_val);
    let pr_head = pr_val.get("head").and_then(|h| h.get("sha")).and_then(Value::as_str).map(ToOwned::to_owned);
    let merge_sha = pr_val.get("merge_commit_sha").and_then(Value::as_str).map(ToOwned::to_owned);

    let mut obs = PrObservation {
        exists: true, number, url, state, merged,
        head_sha: if merged && head_sha.is_some() && merge_sha.as_deref() == head_sha { merge_sha } else { pr_head.clone() },
        checks: Vec::new(), ci_checks_observed: 0, ci_pending: 0, ci_failed: 0,
        unresolved_reviews: 0, changes_requested: 0, rate_limited: false, source: source.into(),
    };
    let Some(ref sha) = pr_head else { return Ok(obs); };

    let (checks_opt, rl1) = fetch_or_missing(repo_root, &format!("/repos/{slug}/commits/{sha}/check-runs?per_page=100"), json!({"check_runs": []}))?;
    if rl1 { obs.rate_limited = true; return Ok(obs); }
    let (status_opt, rl2) = fetch_or_missing(repo_root, &format!("/repos/{slug}/commits/{sha}/status"), json!({"statuses": []}))?;
    if rl2 { obs.rate_limited = true; return Ok(obs); }
    let (checks, observed, pending, failed, rl_check) =
        classify_checks(&checks_opt.unwrap_or_else(|| json!({})), status_opt.as_ref(), ignore_checks);
    obs.checks = checks;
    obs.ci_checks_observed = observed;
    obs.ci_pending = pending;
    obs.ci_failed = failed;
    obs.rate_limited = obs.rate_limited || rl_check;

    if let Some(num) = number {
        let (revs_opt, rl3) = fetch_or_missing(repo_root, &format!("/repos/{slug}/pulls/{num}/reviews?per_page=100"), json!([]))?;
        if rl3 { obs.rate_limited = true; return Ok(obs); }
        let (coms_opt, rl4) = fetch_or_missing(repo_root, &format!("/repos/{slug}/pulls/{num}/comments?per_page=100"), json!([]))?;
        if rl4 { obs.rate_limited = true; return Ok(obs); }
        let (unresolved, chg_req) = classify_reviews(
            &revs_opt.unwrap_or_else(|| json!([])), &coms_opt.unwrap_or_else(|| json!([])), sha,
        );
        obs.unresolved_reviews = unresolved;
        obs.changes_requested = chg_req;
    }
    Ok(obs)
}

fn check_local_receipts(repo_root: &Path, spec: &ProjectSpec, required: &[String]) -> (bool, Vec<String>) {
    if required.is_empty() { return (true, Vec::new()); }
    let res = verify_receipts_for_current_state(repo_root, spec, required, false);
    let ok = res["status"] == "PASS";
    let missing = res["missing"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(ToOwned::to_owned)).collect())
        .unwrap_or_default();
    (ok, missing)
}

/// Evaluate PR convergence (optionally polling until CI settles or timeout expires).
pub fn evaluate_pr_loop(repo_root: &Path, spec: &ProjectSpec, opts: &LoopOptions) -> Result<LoopEvaluation, String> {
    let t0 = Instant::now();
    let deadline = Duration::from_secs(opts.timeout_secs.max(1));
    let interval = Duration::from_secs(opts.interval_secs.max(1));
    let branch = current_git_branch(repo_root);
    let head_sha = repo_head_sha(repo_root);
    let clean_tree = repo_is_clean(repo_root);
    let (receipts_ok, missing_receipts) = check_local_receipts(repo_root, spec, &opts.required_receipts);
    let slug_info = resolve_repo_slug(repo_root, branch.as_deref());
    let repo_slug = slug_info.as_ref().map(|(s, _)| s.clone());
    let remote_branch = slug_info.as_ref().and_then(|(_, rb)| rb.clone());

    let mut polls = 0usize;
    loop {
        polls += 1;
        let pr = if opts.offline {
            PrObservation::missing("offline")
        } else if let Some(ref slug) = repo_slug {
            observe_pr(repo_root, slug, remote_branch.as_deref(), head_sha.as_deref(), opts.pr_number, &opts.ignore_checks)?
        } else {
            PrObservation::missing("no_github_remote")
        };
        let pr_open_or_merged = pr.merged || pr.state.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("open"));
        let pr_head_matches = head_sha.is_some() && pr.head_sha == head_sha;
        let req = KernelLoopRequest {
            clean_tree, receipts_verified: receipts_ok, pr_exists: pr.exists, pr_open_or_merged, pr_head_matches,
            require_ci: opts.require_ci, ci_checks_observed: pr.ci_checks_observed, ci_pending: pr.ci_pending,
            ci_failed: pr.ci_failed, require_zero_unresolved: opts.require_reviews,
            unresolved_reviews: pr.unresolved_reviews, changes_requested: pr.changes_requested,
            rate_limited: pr.rate_limited, allow_rate_limited: opts.allow_rate_limited,
        };
        let kv = eval_loop(&req)?;
        if !(opts.wait && !opts.offline && kv.next_action == "wait_ci") || t0.elapsed() >= deadline {
            return Ok(LoopEvaluation {
                request: req, verdict: kv.verdict, next_action: kv.next_action, branch, head_sha,
                repo_slug, pr, missing_receipts, polls, duration_ms: t0.elapsed().as_millis(),
            });
        }
        thread::sleep(interval.min(deadline.saturating_sub(t0.elapsed())));
    }
}
