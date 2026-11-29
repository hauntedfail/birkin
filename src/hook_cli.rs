//! Hook CLI subcommand definitions and handlers (`birkin hook ...`).

use crate::config_utils::load_policy;
use crate::constants::{default_hermes_home, EXIT_PASS, EXIT_STATIC, EXIT_TOOL_ERROR};
use crate::hooks::{
    extract_claude_edited_paths, read_claude_stdin_payload, run_post_edit_hook,
    run_pre_commit_hook,
};
use crate::ledger::verify_receipts_for_current_state;
use crate::models::RuntimePolicy;
use crate::pre_tool_guard::evaluate_pre_tool_call;
use crate::project_init::detect_project_spec;
use crate::project_models::{find_repo_root, find_spec_file, load_project_spec, ProjectSpec};
use clap::Subcommand;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Subcommand, Debug)]
pub enum HookAction {
    #[command(name = "pre-tool")]
    PreTool {
        #[arg(long)]
        tool: String,
        #[arg(long = "json-stdin")]
        json_stdin: bool,
        #[arg(long)]
        args: Option<String>,
        #[arg(long)]
        session_id: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    #[command(name = "post-edit")]
    PostEdit {
        #[arg(long, num_args = 0..)]
        files: Vec<PathBuf>,
        #[arg(long)]
        claude_stdin: bool,
        #[arg(long)]
        semantic: bool,
        #[arg(long)]
        block_on_error: bool,
        #[arg(long)]
        require_spec: bool,
        #[arg(long, default_value = "hook")]
        surface: String,
    },
    #[command(name = "pre-commit")]
    PreCommit {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    #[command(name = "pre-complete")]
    PreComplete {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, default_value = "check,verify")]
        require: String,
        #[arg(long)]
        auto_proofs: bool,
        #[arg(long)]
        require_clean: bool,
    },
}

fn load_or_detect_spec(path: &Path) -> Result<(PathBuf, ProjectSpec), String> {
    let repo_root = find_repo_root(path);
    if find_spec_file(&repo_root).is_some() {
        let (spec, _) = load_project_spec(&repo_root, None)?;
        return Ok((repo_root, spec));
    }
    Ok((repo_root.clone(), detect_project_spec(&repo_root)))
}

fn spec_has_declared_proofs(spec: &ProjectSpec) -> bool {
    let has_arch = spec.proofs.prove_architecture
        && (!spec.architecture.layers.is_empty()
            || !spec.architecture.forbidden_imports.is_empty());
    has_arch
        || !spec.proofs.state_machines.is_empty()
        || !spec.proofs.policies.is_empty()
        || !spec.proofs.lean_projects.is_empty()
}

pub fn handle_hook_pre_tool(
    tool: &str,
    json_stdin: bool,
    args_json: Option<&str>,
    session_id: Option<&str>,
    state_dir: Option<&Path>,
    policy_path: Option<&Path>,
) -> i32 {
    let raw_args = if let Some(inline) = args_json {
        inline.to_string()
    } else if json_stdin {
        let mut buf = String::new();
        if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
            eprintln!("ERROR: failed reading pre-tool stdin: {e}");
            return EXIT_TOOL_ERROR;
        }
        buf
    } else {
        "{}".to_string()
    };

    let parsed: Value = match serde_json::from_str(if raw_args.trim().is_empty() {
        "{}"
    } else {
        &raw_args
    }) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: invalid pre-tool JSON args: {e}");
            return EXIT_TOOL_ERROR;
        }
    };

    let default_policy = default_hermes_home().join("birkin-policy.yaml");
    let resolved_policy = match policy_path {
        Some(p) => load_policy(p).unwrap_or_default(),
        None if default_policy.is_file() => load_policy(&default_policy).unwrap_or_default(),
        None => RuntimePolicy::default(),
    };

    let decision = evaluate_pre_tool_call(
        tool,
        &parsed,
        session_id,
        state_dir,
        &resolved_policy.runtime_guards.forbid_public_surface_tokens,
    );
    if decision.is_blocked() {
        println!(
            "{}",
            serde_json::to_string(&decision).unwrap_or_else(|_| "{}".into())
        );
        return EXIT_STATIC;
    }
    EXIT_PASS
}

pub fn handle_hook_post_edit(
    files: &[PathBuf],
    claude_stdin: bool,
    semantic: bool,
    block_on_error: bool,
    require_spec: bool,
    surface: &str,
) -> i32 {
    if claude_stdin {
        let Ok(payload) = read_claude_stdin_payload() else {
            return EXIT_PASS;
        };
        let paths = extract_claude_edited_paths(&payload);
        if paths.is_empty() {
            return EXIT_PASS;
        }
        let Ok((code, findings, feedback)) =
            run_post_edit_hook(&paths, "claude-hook", semantic, false)
        else {
            return EXIT_PASS;
        };
        if !findings.is_empty() && !feedback.is_empty() {
            println!(
                "{}",
                json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PostToolUse",
                        "additionalContext": feedback,
                    }
                })
            );
        }
        return if block_on_error { code } else { EXIT_PASS };
    }

    match run_post_edit_hook(files, surface, semantic, require_spec) {
        Ok((code, _, feedback)) => {
            if !feedback.is_empty() {
                if code != EXIT_PASS {
                    eprintln!("{feedback}");
                } else {
                    println!("{feedback}");
                }
            }
            if block_on_error { code } else { EXIT_PASS }
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            EXIT_TOOL_ERROR
        }
    }
}

pub fn handle_hook_pre_commit(path: &Path) -> i32 {
    let repo_root = find_repo_root(path);
    match run_pre_commit_hook(&repo_root) {
        Ok((code, _, feedback)) => {
            if !feedback.is_empty() {
                if code != EXIT_PASS {
                    eprintln!("{feedback}");
                } else {
                    println!("{feedback}");
                }
            }
            code
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            EXIT_TOOL_ERROR
        }
    }
}

pub fn handle_hook_pre_complete(
    path: &Path,
    require: &str,
    auto_proofs: bool,
    require_clean: bool,
) -> i32 {
    let (repo_root, spec) = match load_or_detect_spec(path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return EXIT_TOOL_ERROR;
        }
    };
    let mut reqs: Vec<String> = require
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if auto_proofs && spec_has_declared_proofs(&spec) && !reqs.iter().any(|r| r == "prove") {
        reqs.push("prove".to_string());
    }
    let res = verify_receipts_for_current_state(&repo_root, &spec, &reqs, require_clean);
    if res["status"] == "PASS" {
        return EXIT_PASS;
    }
    eprintln!(
        "[birkin] Missing passing receipts for exact current revision: missing={}",
        res["missing"]
    );
    EXIT_STATIC
}

pub fn dispatch_hook(action: HookAction) -> i32 {
    match action {
        HookAction::PreTool {
            tool,
            json_stdin,
            args,
            session_id,
            state_dir,
            policy,
        } => handle_hook_pre_tool(
            &tool,
            json_stdin,
            args.as_deref(),
            session_id.as_deref(),
            state_dir.as_deref(),
            policy.as_deref(),
        ),
        HookAction::PostEdit {
            files,
            claude_stdin,
            semantic,
            block_on_error,
            require_spec,
            surface,
        } => handle_hook_post_edit(
            &files,
            claude_stdin,
            semantic,
            block_on_error,
            require_spec,
            &surface,
        ),
        HookAction::PreCommit { path } => handle_hook_pre_commit(&path),
        HookAction::PreComplete {
            path,
            require,
            auto_proofs,
            require_clean,
        } => handle_hook_pre_complete(&path, &require, auto_proofs, require_clean),
    }
}
