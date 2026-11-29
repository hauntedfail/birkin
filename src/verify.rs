//! Canonical verification command runner with process-group timeout enforcement
//! and structured diagnostic ingestion (`cargo_json`, SARIF 2.1.0).

use crate::project_models::{ProjectFinding, ProjectSpec, VerifyCommand};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

fn tail_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        s.chars().skip(count - max_chars).collect()
    }
}

fn normalize_diag_path(raw_path: &str, repo_root: &Path) -> String {
    let trimmed = raw_path
        .strip_prefix("file://")
        .unwrap_or(raw_path)
        .replace('\\', "/");
    let p = Path::new(&trimmed);
    if p.is_absolute() {
        if let Ok(rel) = p.strip_prefix(repo_root) {
            return rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
        }
        if let Ok(canon_root) = std::fs::canonicalize(repo_root) {
            if let Ok(rel) = p.strip_prefix(&canon_root) {
                return rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
            }
        }
    }
    trimmed.trim_start_matches("./").to_string()
}

/// Parse NDJSON lines from `cargo clippy/check --message-format=json` into structured findings.
pub fn parse_cargo_json_diagnostics(
    stdout: &str,
    repo_root: &Path,
    vc: &VerifyCommand,
) -> Vec<ProjectFinding> {
    let mut findings = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if val.get("reason").and_then(Value::as_str) != Some("compiler-message") {
            continue;
        }
        let Some(msg_obj) = val.get("message").and_then(Value::as_object) else {
            continue;
        };
        let level = msg_obj.get("level").and_then(Value::as_str).unwrap_or("");
        let severity = match level {
            "error" | "error: internal compiler error" => "error",
            "warning" => "warning",
            _ => continue,
        };
        let text = msg_obj
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if text.is_empty() || text.starts_with("aborting due to") || text.contains("warning emitted") || text.contains("warnings emitted") {
            continue;
        }
        let code = msg_obj
            .get("code")
            .and_then(Value::as_object)
            .and_then(|c| c.get("code"))
            .and_then(Value::as_str)
            .unwrap_or(level);
        let spans = msg_obj
            .get("spans")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let primary = spans
            .iter()
            .find(|s| s.get("is_primary").and_then(Value::as_bool) == Some(true))
            .or_else(|| spans.first());
        let file = primary
            .and_then(|s| s.get("file_name"))
            .and_then(Value::as_str)
            .map(|f| normalize_diag_path(f, repo_root));
        let line_no = primary
            .and_then(|s| s.get("line_start"))
            .and_then(Value::as_u64)
            .map(|n| n as usize);
        let help_hint = msg_obj
            .get("children")
            .and_then(Value::as_array)
            .and_then(|children| {
                children.iter().find_map(|ch| {
                    let cl = ch.get("level").and_then(Value::as_str)?;
                    if matches!(cl, "help" | "note") {
                        ch.get("message").and_then(Value::as_str).map(str::to_string)
                    } else {
                        None
                    }
                })
            });
        let remediation = help_hint.unwrap_or_else(|| {
            format!("Resolve `{code}` reported by `{}` and re-run `birkin check --run-verify`.", vc.cmd)
        });
        let mut details = BTreeMap::new();
        details.insert("verify_command".into(), json!(vc.name));
        details.insert("tool".into(), json!("cargo_json"));
        details.insert("code".into(), json!(code));
        findings.push(ProjectFinding {
            rule: format!("VERIFY_DIAG:{}:{code}", vc.name),
            category: "admission".into(),
            severity: severity.into(),
            file,
            line: line_no,
            message: text.to_string(),
            remediation,
            details,
        });
    }
    findings
}

/// Parse SARIF 2.1.0 JSON stdout from external linters/scanners into structured findings.
pub fn parse_sarif_diagnostics(
    stdout: &str,
    repo_root: &Path,
    vc: &VerifyCommand,
) -> Result<Vec<ProjectFinding>, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let root: Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("Invalid SARIF JSON from '{}': {e}", vc.name))?;
    let Some(runs) = root.get("runs").and_then(Value::as_array) else {
        return Err(format!("SARIF output from '{}' is missing top-level `runs` array.", vc.name));
    };

    let mut findings = Vec::new();
    for run in runs {
        let tool_name = run
            .get("tool")
            .and_then(|t| t.get("driver"))
            .and_then(|d| d.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("sarif");
        let Some(results) = run.get("results").and_then(Value::as_array) else {
            continue;
        };
        for item in results {
            let rule_id = item
                .get("ruleId")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let level = item
                .get("level")
                .and_then(Value::as_str)
                .unwrap_or("warning");
            let severity = match level {
                "error" => "error",
                "warning" => "warning",
                "note" | "none" => continue,
                _ => "warning",
            };
            let msg = item
                .get("message")
                .and_then(|m| m.get("text").or_else(|| m.get("markdown")))
                .and_then(Value::as_str)
                .unwrap_or("SARIF diagnostic reported.")
                .trim();
            let phys = item
                .get("locations")
                .and_then(Value::as_array)
                .and_then(|locs| locs.first())
                .and_then(|loc| loc.get("physicalLocation"));
            let file = phys
                .and_then(|p| p.get("artifactLocation"))
                .and_then(|a| a.get("uri"))
                .and_then(Value::as_str)
                .map(|u| normalize_diag_path(u, repo_root));
            let line_no = phys
                .and_then(|p| p.get("region"))
                .and_then(|r| r.get("startLine"))
                .and_then(Value::as_u64)
                .map(|n| n as usize);
            let mut details = BTreeMap::new();
            details.insert("verify_command".into(), json!(vc.name));
            details.insert("tool".into(), json!(tool_name));
            details.insert("rule_id".into(), json!(rule_id));
            findings.push(ProjectFinding {
                rule: format!("VERIFY_DIAG:{}:{rule_id}", vc.name),
                category: "admission".into(),
                severity: severity.into(),
                file,
                line: line_no,
                message: msg.to_string(),
                remediation: format!(
                    "Resolve SARIF rule `{rule_id}` ({tool_name}) reported by `{}`.",
                    vc.cmd
                ),
                details,
            });
        }
    }
    Ok(findings)
}

enum CmdOutcome {
    Finished {
        code: i32,
        ok: bool,
        stdout: String,
        combined: String,
    },
    TimedOut {
        combined: String,
    },
    SpawnError(String),
}

fn execute_with_timeout(repo_root: &Path, cmd: &str, timeout_secs: u64) -> CmdOutcome {
    #[cfg(windows)]
    let mut command = {
        let mut c = Command::new("cmd");
        c.args(["/C", cmd]);
        c
    };
    #[cfg(not(windows))]
    let mut command = {
        let mut c = Command::new("sh");
        c.args(["-c", cmd]);
        c
    };
    command
        .current_dir(repo_root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Place the shell and its descendants into their own process group on Unix so
    // a timeout terminates the entire subtree and closes inherited stdio pipes.
    #[cfg(unix)]
    command.process_group(0);

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(err) => return CmdOutcome::SpawnError(err.to_string()),
    };

    let stdout_handle = child.stdout.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });

    let limit = Duration::from_secs(timeout_secs.max(1));
    let started = Instant::now();
    let mut timed_out = false;
    let mut exit_code = 1;
    let mut ok = false;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code().unwrap_or(1);
                ok = status.success();
                break;
            }
            Ok(None) => {
                if started.elapsed() >= limit {
                    timed_out = true;
                    #[cfg(unix)]
                    unsafe {
                        libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
                    }
                    #[cfg(windows)]
                    {
                        let _ = Command::new("taskkill")
                            .args(["/F", "/T", "/PID", &child.id().to_string()])
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }

    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
    let combined = format!("{stdout}\n{stderr}");

    if timed_out {
        CmdOutcome::TimedOut { combined }
    } else {
        CmdOutcome::Finished {
            code: exit_code,
            ok,
            stdout,
            combined,
        }
    }
}

pub fn run_verify_commands(
    repo_root: &Path,
    spec: &ProjectSpec,
) -> (Vec<ProjectFinding>, Vec<Value>) {
    let mut findings = Vec::new();
    let mut results = Vec::new();

    for vc in &spec.verify.commands {
        let t0 = Instant::now();
        let outcome = execute_with_timeout(repo_root, &vc.cmd, vc.timeout_seconds);
        let dur_ms = t0.elapsed().as_millis() as u64;

        match outcome {
            CmdOutcome::Finished {
                code,
                ok,
                stdout,
                combined,
            } => {
                let tail = tail_chars(combined.trim(), 1500);
                let mut parsed_diags: Vec<ProjectFinding> = Vec::new();
                let mut diag_parse_err: Option<String> = None;

                match vc.diagnostics_format.as_deref() {
                    Some("cargo_json") => {
                        parsed_diags = parse_cargo_json_diagnostics(&stdout, repo_root, vc);
                    }
                    Some("sarif") => match parse_sarif_diagnostics(&stdout, repo_root, vc) {
                        Ok(d) => parsed_diags = d,
                        Err(err) => diag_parse_err = Some(err),
                    },
                    _ => {}
                }

                let diag_count = parsed_diags.len();
                let parsed_has_errors = parsed_diags.iter().any(|f| f.severity == "error");
                let mut row = json!({
                    "name": vc.name, "cmd": vc.cmd, "kind": vc.kind,
                    "exit_code": code, "duration_ms": dur_ms,
                    "status": if ok && diag_parse_err.is_none() { "PASS" } else { "FAIL" },
                    "output_tail": tail,
                });
                if let Some(ref fmt) = vc.diagnostics_format {
                    if fmt != "none" {
                        row["diagnostics_format"] = json!(fmt);
                        row["diagnostics_parsed"] = json!(diag_count);
                    }
                }
                results.push(row);

                if let Some(err) = diag_parse_err {
                    findings.push(ProjectFinding {
                        rule: format!("ADMISSION_DIAG_PARSE_ERROR:{}", vc.name),
                        category: "admission".into(),
                        severity: "error".into(),
                        file: None,
                        line: None,
                        message: err,
                        remediation: format!(
                            "Ensure `{}` emits valid {} on stdout or adjust diagnostics_format.",
                            vc.cmd,
                            vc.diagnostics_format.as_deref().unwrap_or("diagnostics")
                        ),
                        details: BTreeMap::new(),
                    });
                }

                findings.extend(parsed_diags);

                if !ok && !parsed_has_errors {
                    let mut details = BTreeMap::new();
                    details.insert("exit_code".into(), json!(code));
                    details.insert("output_tail".into(), json!(tail_chars(&tail, 600)));
                    findings.push(ProjectFinding {
                        rule: format!("ADMISSION_VERIFY_FAILED:{}", vc.name),
                        category: "admission".into(),
                        severity: "error".into(),
                        file: None,
                        line: None,
                        message: format!(
                            "Canonical verify command '{}' (`{}`) failed with exit {code}.",
                            vc.name, vc.cmd
                        ),
                        remediation: format!(
                            "Run `{}` locally, fix the reported failures, and re-run `birkin check --run-verify`.",
                            vc.cmd
                        ),
                        details,
                    });
                }
            }
            CmdOutcome::TimedOut { combined } => {
                let tail = tail_chars(combined.trim(), 1500);
                results.push(json!({
                    "name": vc.name, "cmd": vc.cmd, "kind": vc.kind,
                    "exit_code": 124, "duration_ms": dur_ms,
                    "timeout_seconds": vc.timeout_seconds,
                    "status": "TIMEOUT", "output_tail": tail,
                }));
                let mut details = BTreeMap::new();
                details.insert("exit_code".into(), json!(124));
                details.insert("timed_out".into(), json!(true));
                details.insert("timeout_seconds".into(), json!(vc.timeout_seconds));
                details.insert("output_tail".into(), json!(tail_chars(&tail, 600)));
                findings.push(ProjectFinding {
                    rule: format!("ADMISSION_VERIFY_TIMEOUT:{}", vc.name),
                    category: "admission".into(),
                    severity: "error".into(),
                    file: None,
                    line: None,
                    message: format!(
                        "Canonical verify command '{}' (`{}`) timed out after {}s.",
                        vc.name, vc.cmd, vc.timeout_seconds
                    ),
                    remediation: format!(
                        "Investigate why `{}` hung or increase timeout_seconds in .birkin/config.yaml.",
                        vc.cmd
                    ),
                    details,
                });
            }
            CmdOutcome::SpawnError(err) => {
                results.push(json!({
                    "name": vc.name, "cmd": vc.cmd, "kind": vc.kind,
                    "exit_code": 127, "duration_ms": dur_ms,
                    "status": "ERROR", "output_tail": err,
                }));
                findings.push(ProjectFinding {
                    rule: format!("ADMISSION_VERIFY_FAILED:{}", vc.name),
                    category: "admission".into(),
                    severity: "error".into(),
                    file: None,
                    line: None,
                    message: format!("Failed spawning verify command '{}': {err}", vc.name),
                    remediation: format!("Ensure `{}` is executable in PATH.", vc.cmd),
                    details: BTreeMap::new(),
                });
            }
        }
    }

    (findings, results)
}
