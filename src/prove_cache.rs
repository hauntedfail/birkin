//! Precompiled Lean 4 prelude cache (`.olean`) and content-addressed proof result cache.
//!
//! Eliminates repeated prelude re-elaboration on cold runs and caches passing kernel
//! verification results keyed by exact Lean toolchain version, memory limit, and input hashes.
//! Failing proofs are never cached; `--no-cache` or `BIRKIN_NO_CACHE=1` bypasses the cache.

use crate::config_utils::sha256_hex;
use crate::constants::home_dir;
use crate::project_models::ProjectFinding;
use crate::proof_models::{lean_memory_args, LeanProjectSpec};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use walkdir::WalkDir;

static LEAN_VERSION_BY_DIR: OnceLock<Mutex<BTreeMap<PathBuf, Option<String>>>> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedProofEntry {
    pub lean_version: String,
    pub theorems_proved: Vec<String>,
    pub axioms_audited: BTreeMap<String, Vec<String>>,
    pub cached_at: String,
}

/// Resolve the root cache directory (`$BIRKIN_CACHE_DIR` or `~/.birkin/cache`).
pub fn default_cache_dir() -> PathBuf {
    if let Ok(val) = env::var("BIRKIN_CACHE_DIR") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    home_dir().join(".birkin").join("cache")
}

/// Returns true unless cache is explicitly disabled via CLI flag or `BIRKIN_NO_CACHE=1`.
pub fn cache_enabled(no_cache_flag: bool) -> bool {
    if no_cache_flag {
        return false;
    }
    match env::var("BIRKIN_NO_CACHE") {
        Ok(v) => {
            let low = v.trim().to_ascii_lowercase();
            !(low == "1" || low == "true" || low == "yes")
        }
        Err(_) => true,
    }
}

/// Detect installed `lean --version` resolved from `target_dir` (cached per directory).
pub fn detect_lean_version_in(target_dir: &Path) -> Option<String> {
    let key = fs::canonicalize(target_dir).unwrap_or_else(|_| target_dir.to_path_buf());
    let map = LEAN_VERSION_BY_DIR.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Ok(guard) = map.lock() {
        if let Some(cached) = guard.get(&key) {
            return cached.clone();
        }
    }
    let probed = (|| {
        let out = Command::new("lean")
            .arg("--version")
            .current_dir(&key)
            .stdin(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s.is_empty() { None } else { Some(s) }
    })();
    if let Ok(mut guard) = map.lock() {
        guard.insert(key, probed.clone());
    }
    probed
}

/// Detect installed `lean --version` from the current working directory.
pub fn detect_lean_version() -> Option<String> {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    detect_lean_version_in(&cwd)
}

/// Ensure `BirkinProofPrelude.olean` is compiled once per `(lean_version, prelude_src)`,
/// resolving the Lean toolchain from `target_dir`.
///
/// Returns `(prelude_dir, prelude_hash, was_cache_hit)`.
pub fn ensure_precompiled_prelude(
    target_dir: &Path,
    prelude_src: &str,
    memory_limit_mb: u64,
) -> Result<(PathBuf, String, bool), String> {
    let lean_ver = detect_lean_version_in(target_dir)
        .ok_or_else(|| "Required executable 'lean' not found in PATH".to_string())?;
    let key_material = format!("prelude-v1\n{lean_ver}\n{prelude_src}");
    let hash = sha256_hex(key_material.as_bytes());
    let short = &hash[..24];
    let dir = default_cache_dir().join("prelude").join(short);
    let olean = dir.join("BirkinProofPrelude.olean");
    if olean.is_file() {
        return Ok((dir, hash, true));
    }

    fs::create_dir_all(&dir)
        .map_err(|e| format!("Failed creating prelude cache dir {}: {e}", dir.display()))?;
    let lean_file = dir.join("BirkinProofPrelude.lean");
    let pid = std::process::id();
    let tmp_lean = dir.join(format!("BirkinProofPrelude.{pid}.lean"));
    let tmp_olean = dir.join(format!("BirkinProofPrelude.{pid}.olean"));

    let full_prelude = format!("{prelude_src}\nend BirkinProof\n");
    if !lean_file.is_file() {
        fs::write(&tmp_lean, &full_prelude)
            .map_err(|e| format!("Failed writing prelude source: {e}"))?;
        let _ = fs::rename(&tmp_lean, &lean_file);
    }

    let mut args = lean_memory_args(memory_limit_mb);
    args.push("-R".into());
    args.push(dir.to_string_lossy().into_owned());
    args.push("-o".into());
    args.push(tmp_olean.to_string_lossy().into_owned());
    args.push(lean_file.to_string_lossy().into_owned());

    let out = Command::new("lean")
        .args(&args)
        .current_dir(target_dir)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Failed spawning lean for prelude compilation: {e}"))?;
    if !out.status.success() {
        let _ = fs::remove_file(&tmp_olean);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "Failed compiling BirkinProofPrelude.olean: {} {}",
            stdout.trim(),
            stderr.trim()
        ));
    }

    fs::rename(&tmp_olean, &olean)
        .or_else(|_| {
            if olean.is_file() {
                let _ = fs::remove_file(&tmp_olean);
                Ok(())
            } else {
                fs::copy(&tmp_olean, &olean).map(|_| {
                    let _ = fs::remove_file(&tmp_olean);
                })
            }
        })
        .map_err(|e| format!("Failed finalizing {}: {e}", olean.display()))?;

    Ok((dir, hash, false))
}

/// Compute content-addressed cache key for generated proof obligations.
pub fn generated_obligation_cache_key(
    lean_version: &str,
    prelude_hash: &str,
    obligation_source: &str,
    require_standard_axioms_only: bool,
    memory_limit_mb: u64,
) -> String {
    let mut h = Sha256::new();
    h.update(b"birkin-proof-gen-v1\n");
    h.update(lean_version.as_bytes());
    h.update(b"\n");
    h.update(prelude_hash.as_bytes());
    h.update(b"\n");
    h.update(if require_standard_axioms_only {
        b"std1\n"
    } else {
        b"std0\n"
    });
    h.update(memory_limit_mb.to_be_bytes());
    h.update(b"\n");
    h.update(obligation_source.as_bytes());
    format!("{:x}", h.finalize())
}

fn lakefile_has_local_path_dependency(filename: &str, content: &str) -> bool {
    if filename == "lakefile.toml" {
        let mut in_require = false;
        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') {
                in_require = line.starts_with("[[require]]") || line.starts_with("[require");
                continue;
            }
            if in_require
                && (line.starts_with("path ") || line.starts_with("path="))
                && line.contains('=')
            {
                return true;
            }
            if line.starts_with("require") && line.contains("path") && line.contains('=') {
                return true;
            }
        }
        return false;
    }
    if filename == "lakefile.lean" {
        let cleaned: String = content
            .lines()
            .map(|l| l.split("--").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        let tokens: Vec<&str> = cleaned.split_whitespace().collect();
        for i in 0..tokens.len() {
            if tokens[i] == "require" {
                let window = &tokens[i + 1..(i + 12).min(tokens.len())];
                if let Some(pos) = window.iter().position(|t| *t == "from") {
                    if let Some(next) = window.get(pos + 1) {
                        if *next != "git" {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

/// Hash all Lean sources and Lake manifests inside a custom Lean project directory.
/// Returns `None` conservatively if symlinks, walk errors, or local path dependencies exist.
pub fn hash_lean_project_inputs(
    project_dir: &Path,
    modules: &[String],
    theorems: &[String],
    require_zero_sorry: bool,
    require_standard_axioms_only: bool,
    memory_limit_mb: u64,
    lean_version: &str,
) -> Option<String> {
    if !project_dir.is_dir() {
        return None;
    }
    let mut h = Sha256::new();
    h.update(b"birkin-proof-proj-v1\n");
    h.update(lean_version.as_bytes());
    h.update(b"\n");
    h.update(if require_zero_sorry { b"z1" } else { b"z0" });
    h.update(if require_standard_axioms_only {
        b"a1"
    } else {
        b"a0"
    });
    h.update(memory_limit_mb.to_be_bytes());
    for m in modules {
        h.update(b"M:");
        h.update(m.as_bytes());
        h.update(b"\n");
    }
    for t in theorems {
        h.update(b"T:");
        h.update(t.as_bytes());
        h.update(b"\n");
    }

    let mut files = Vec::new();
    for entry_res in WalkDir::new(project_dir)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| e.file_name().to_str() != Some(".lake"))
    {
        let entry = entry_res.ok()?;
        if entry.path_is_symlink() {
            // Symlink targets may live outside project_dir; disable caching conservatively.
            return None;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ext == "lean"
            || name == "lakefile.toml"
            || name == "lakefile.lean"
            || name == "lake-manifest.json"
            || name == "lean-toolchain"
        {
            files.push(p.to_path_buf());
        }
    }
    files.sort();
    for f in files {
        let rel = f.strip_prefix(project_dir).unwrap_or(&f);
        let bytes = fs::read(&f).ok()?;
        let name = f.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name == "lakefile.toml" || name == "lakefile.lean" {
            let text = String::from_utf8_lossy(&bytes);
            if lakefile_has_local_path_dependency(name, &text) {
                return None;
            }
        }
        h.update(b"F:");
        h.update(rel.to_string_lossy().as_bytes());
        h.update(b"\0");
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(&bytes);
    }
    Some(format!("{:x}", h.finalize()))
}

pub fn lookup_proof_cache(key: &str) -> Option<CachedProofEntry> {
    let path = default_cache_dir().join("proofs").join(format!("{key}.json"));
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn store_proof_cache(
    key: &str,
    lean_version: &str,
    theorems_proved: &[String],
    axioms_audited: &BTreeMap<String, Vec<String>>,
) {
    let dir = default_cache_dir().join("proofs");
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let entry = CachedProofEntry {
        lean_version: lean_version.to_string(),
        theorems_proved: theorems_proved.to_vec(),
        axioms_audited: axioms_audited.clone(),
        cached_at: Utc::now().to_rfc3339(),
    };
    let Ok(payload) = serde_json::to_string_pretty(&entry) else {
        return;
    };
    let target = dir.join(format!("{key}.json"));
    let tmp = dir.join(format!("{key}.{}.tmp", std::process::id()));
    if fs::write(&tmp, payload).is_ok() {
        let _ = fs::rename(&tmp, &target);
    }
}

enum ParityRunResult {
    Finished { ok: bool, code: Option<i32>, stdout: String, stderr: String },
    TimedOut,
    SpawnError(String),
}

fn run_parity_with_timeout(cmd: &str, cwd: &Path, timeout_secs: u64) -> ParityRunResult {
    #[cfg(unix)]
    let mut command = {
        let mut c = Command::new("sh");
        c.args(["-c", cmd]);
        c
    };
    #[cfg(windows)]
    let mut command = {
        let mut c = Command::new("cmd");
        c.args(["/C", cmd]);
        c
    };
    #[cfg(unix)]
    command.process_group(0);
    let mut child = match command
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return ParityRunResult::SpawnError(e.to_string()),
    };

    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = out_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = err_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = out_thread.join().unwrap_or_default();
                let stderr = err_thread.join().unwrap_or_default();
                return ParityRunResult::Finished {
                    ok: status.success(),
                    code: status.code(),
                    stdout,
                    stderr,
                };
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    #[cfg(unix)]
                    unsafe {
                        libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
                    }
                    #[cfg(windows)]
                    {
                        let _ = Command::new("taskkill")
                            .args(["/F", "/T", "/PID", &child.id().to_string()])
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    return ParityRunResult::TimedOut;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return ParityRunResult::SpawnError(e.to_string());
            }
        }
    }
}

/// Audit whether a custom Lean project is bound to executable code via `bindings` / `parity_cmd`.
pub fn audit_lean_project_bindings(
    resolved_root: &Path,
    lp: &LeanProjectSpec,
    require_bound_specs: bool,
    timeout_secs: u64,
) -> Vec<ProjectFinding> {
    let mut findings = Vec::new();
    let has_bindings = lp.bindings.iter().any(|b| !b.trim().is_empty());
    let has_parity = lp.parity_cmd.as_deref().is_some_and(|c| !c.trim().is_empty());
    if !lp.allow_abstract && !has_bindings && !has_parity {
        findings.push(ProjectFinding {
            rule: "PROOF_UNBOUND_SPEC".into(),
            category: "proof".into(),
            severity: if require_bound_specs { "error" } else { "warning" }.into(),
            file: Some(lp.dir.clone()),
            line: None,
            message: format!(
                "Lean project '{}' declares no `bindings` or `parity_cmd` linking formal theorems to executable code (vacuous-proof risk).",
                lp.name
            ),
            remediation: "Declare `bindings: [...]` and/or `parity_cmd: \"...\"` in proofs.lean_projects[], or set `allow_abstract: true` for pure kernel specs.".into(),
            details: BTreeMap::new(),
        });
    }
    for rel in &lp.bindings {
        let trimmed = rel.trim();
        let target = resolved_root.join(trimmed);
        if trimmed.is_empty() || !target.is_file() {
            findings.push(ProjectFinding {
                rule: "PROOF_BINDING_MISSING".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: Some(rel.clone()),
                line: None,
                message: format!(
                    "Lean project '{}' binding path '{}' is not an existing file.",
                    lp.name, rel
                ),
                remediation: "Fix proofs.lean_projects[].bindings to point to real source/parity test files.".into(),
                details: BTreeMap::new(),
            });
        }
    }
    if let Some(ref cmd) = lp.parity_cmd {
        let trimmed = cmd.trim();
        if !trimmed.is_empty() {
            match run_parity_with_timeout(trimmed, resolved_root, timeout_secs) {
                ParityRunResult::Finished { ok: true, .. } => {}
                ParityRunResult::Finished { code, stdout, stderr, .. } => {
                    let msg = format!("{} {}", stdout.trim(), stderr.trim());
                    let snippet: String = msg.chars().take(300).collect();
                    findings.push(ProjectFinding {
                        rule: format!("PROOF_PARITY_FAILED:{}", lp.name),
                        category: "proof".into(),
                        severity: "error".into(),
                        file: Some(lp.dir.clone()),
                        line: None,
                        message: format!(
                            "Differential parity command `{trimmed}` failed for '{}' (exit {code:?}): {snippet}",
                            lp.name,
                        ),
                        remediation: "Restore parity between the Lean specification and executable implementation.".into(),
                        details: BTreeMap::new(),
                    });
                }
                ParityRunResult::TimedOut => {
                    findings.push(ProjectFinding {
                        rule: format!("PROOF_PARITY_TIMEOUT:{}", lp.name),
                        category: "proof".into(),
                        severity: "error".into(),
                        file: Some(lp.dir.clone()),
                        line: None,
                        message: format!(
                            "Differential parity command `{trimmed}` timed out after {}s for '{}'.",
                            timeout_secs.max(1),
                            lp.name
                        ),
                        remediation: "Keep parity checks bounded or raise proofs.timeout_seconds.".into(),
                        details: BTreeMap::new(),
                    });
                }
                ParityRunResult::SpawnError(e) => {
                    findings.push(ProjectFinding {
                        rule: format!("PROOF_PARITY_ERROR:{}", lp.name),
                        category: "proof".into(),
                        severity: "error".into(),
                        file: Some(lp.dir.clone()),
                        line: None,
                        message: format!("Failed spawning parity command `{trimmed}`: {e}"),
                        remediation: "Ensure the parity test runner is available on PATH.".into(),
                        details: BTreeMap::new(),
                    });
                }
            }
        }
    }
    findings
}
