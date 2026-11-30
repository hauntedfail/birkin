//! Formal proof orchestration engine for per-repository invariants (`birkin prove`).
//!
//! Extracts repository import-graph facts, compiles `.birkin/config.yaml` obligations to Lean 4
//! via `prove_lean`, verifies them with Lean's kernel, and audits custom Lean projects via `prove_audit`.

use crate::constants::{combine_exit_codes, EXIT_PASS, EXIT_STATIC, EXIT_TOOL_ERROR};
use crate::glob::{fnmatch, matches_any};
use crate::imports_parser::{detect_go_module, extract_imports_for_file};
use crate::project_models::{LayerSpec, ProjectFinding, ProjectSpec};
use crate::prove_audit::{
    audit_axioms, parse_print_axioms, run_lean_process_with_env, summarize_lean_errors,
    verify_lean_project_with_cache, ProcResult,
};
use crate::prove_cache::{
    audit_lean_project_bindings, cache_enabled, detect_lean_version_in, ensure_precompiled_prelude,
    generated_obligation_cache_key, lookup_proof_cache, store_proof_cache,
};
use crate::prove_data::extract_data_relations_facts;
use crate::prove_lean::{
    generate_lean_obligation_with_mode, LayerEdgeFact, ScopedImportFact, LEAN_PRELUDE,
};
use crate::prove_ui::extract_ui_uniformity_facts;
use crate::sensors::collect_target_files;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;
use tempfile::Builder;

const CODE_EXTENSIONS: &[&str] = &[
    ".py", ".go", ".rs", ".lean", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
];

#[derive(Debug, Clone)]
pub struct ProveOutcome {
    pub exit_code: i32,
    pub findings: Vec<ProjectFinding>,
    pub theorems_proved: Vec<String>,
    pub axioms_audited: BTreeMap<String, Vec<String>>,
    pub emitted_path: Option<String>,
    pub architecture_dag_proved: bool,
    pub total_import_edges: usize,
    pub layer_edges_proved: usize,
    pub forbidden_imports_proved: usize,
    pub state_machine_ids: Vec<String>,
    pub policy_ids: Vec<String>,
    pub ui_uniformity_proved: bool,
    pub data_relations_proved: bool,
    pub custom_projects: Vec<Value>,
    pub files_checked: Vec<String>,
    pub cache_hits: usize,
    pub prelude_cached: bool,
    pub duration_ms: u128,
}

fn rel_posix(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    Some(
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

fn layer_for_path<'a>(rel: &str, layers: &'a [LayerSpec]) -> Option<&'a LayerSpec> {
    layers.iter().find(|l| matches_any(rel, &l.paths))
}

/// Extract concrete import-graph facts plus actionable counterexample diagnostics.
pub fn extract_codebase_facts(
    repo_root: &Path,
    spec: &ProjectSpec,
) -> (
    Vec<LayerEdgeFact>,
    Vec<ScopedImportFact>,
    Vec<String>,
    usize,
    Vec<ProjectFinding>,
) {
    let resolved_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let targets = collect_target_files(&resolved_root, spec, None);
    let go_mod = detect_go_module(&resolved_root);

    let mut layer_edges = Vec::new();
    let mut scoped_imports = Vec::new();
    let mut checked = Vec::new();
    let mut counterexamples = Vec::new();
    let mut total_edges = 0usize;

    for path in targets {
        let Some(rel) = rel_posix(&path, &resolved_root) else {
            continue;
        };
        checked.push(rel.clone());
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| format!(".{}", s.to_lowercase()))
            .unwrap_or_default();
        if !CODE_EXTENSIONS.contains(&ext.as_str()) {
            continue;
        }
        let edges = extract_imports_for_file(&path, &resolved_root, go_mod.as_deref());
        total_edges += edges.len();
        let src_layer = layer_for_path(&rel, &spec.architecture.layers);

        for edge in edges {
            if let (Some(sl), Some(ref dst_rel)) = (src_layer, &edge.resolved_path) {
                if let Some(dl) = layer_for_path(dst_rel, &spec.architecture.layers) {
                    layer_edges.push(LayerEdgeFact {
                        src_layer: sl.name.clone(),
                        dst_layer: dl.name.clone(),
                    });
                    if dl.name != sl.name
                        && !sl.allowed_dependencies.iter().any(|a| a == &dl.name)
                    {
                        counterexamples.push(ProjectFinding {
                            rule: "PROOF_ARCH_LAYER_VIOLATION".into(),
                            category: "proof".into(),
                            severity: "error".into(),
                            file: Some(rel.clone()),
                            line: Some(edge.line),
                            message: format!(
                                "Layer '{}' ({rel}) imports layer '{}' ({dst_rel}) via `{}`.",
                                sl.name, dl.name, edge.raw
                            ),
                            remediation: if sl.remediation.is_empty() {
                                format!("Remove disallowed cross-layer import from '{}'.", sl.name)
                            } else {
                                sl.remediation.clone()
                            },
                            details: BTreeMap::new(),
                        });
                    }
                }
            }

            for frule in &spec.architecture.forbidden_imports {
                if !matches_any(&rel, &frule.from_globs) {
                    continue;
                }
                scoped_imports.push(ScopedImportFact {
                    rule_id: frule.id.clone(),
                    raw_import: edge.raw.clone(),
                    resolved_path: edge.resolved_path.clone(),
                });
                let hit = frule.forbid_patterns.iter().any(|pat| {
                    fnmatch(&edge.raw, pat)
                        || edge
                            .resolved_path
                            .as_deref()
                            .map(|rp| fnmatch(rp, pat))
                            .unwrap_or(false)
                });
                if hit {
                    counterexamples.push(ProjectFinding {
                        rule: format!("PROOF_FORBIDDEN_IMPORT:{}", frule.id),
                        category: "proof".into(),
                        severity: "error".into(),
                        file: Some(rel.clone()),
                        line: Some(edge.line),
                        message: format!("{} (found import `{}`)", frule.message, edge.raw),
                        remediation: frule.remediation.clone(),
                        details: BTreeMap::new(),
                    });
                }
            }
        }
    }

    (
        layer_edges,
        scoped_imports,
        checked,
        total_edges,
        counterexamples,
    )
}

fn emit_io_err(file: Option<String>, message: String, remediation: &str) -> Box<ProjectFinding> {
    Box::new(ProjectFinding {
        rule: "PROOF_EMIT_IO_ERROR".into(), category: "proof".into(), severity: "error".into(),
        file, line: None, message, remediation: remediation.into(), details: BTreeMap::new(),
    })
}

fn write_obligation_file(
    resolved_root: &Path,
    spec: &ProjectSpec,
    emit_override: Option<&Path>,
    source: &str,
) -> Result<(PathBuf, Option<String>, Option<tempfile::NamedTempFile>), Box<ProjectFinding>> {
    let configured_emit: Option<PathBuf> = emit_override
        .map(Path::to_path_buf)
        .or_else(|| spec.proofs.emit_path.as_ref().map(|p| resolved_root.join(p)));

    let mut tf = Builder::new().prefix("birkin-proof-").suffix(".lean").tempfile()
        .map_err(|err| emit_io_err(None, format!("Failed creating temp Lean file: {err}"), "Check temporary directory permissions."))?;
    tf.write_all(source.as_bytes())
        .map_err(|err| emit_io_err(None, format!("Failed writing temp Lean file: {err}"), "Check temporary directory permissions."))?;

    if let Some(target) = configured_emit {
        let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let _ = fs::create_dir_all(parent);
        let display = target.to_string_lossy().into_owned();
        let rem = "Check permissions for --emit or proofs.emit_path.";
        let mut staged = Builder::new().prefix(".birkin-emit-").suffix(".tmp").tempfile_in(parent)
            .map_err(|err| emit_io_err(Some(display.clone()), format!("Failed staging generated Lean obligation: {err}"), rem))?;
        staged.write_all(source.as_bytes()).and_then(|_| staged.as_file().sync_all())
            .map_err(|err| emit_io_err(Some(display.clone()), format!("Failed writing generated Lean obligation: {err}"), rem))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).map(|m| m.permissions().mode()).unwrap_or(0o644);
            let _ = fs::set_permissions(staged.path(), fs::Permissions::from_mode(mode));
        }
        staged.persist(&target)
            .map_err(|err| emit_io_err(Some(display.clone()), format!("Failed publishing generated Lean obligation: {}", err.error), rem))?;
        return Ok((tf.path().to_path_buf(), Some(display), Some(tf)));
    }

    let p = tf.path().to_path_buf();
    Ok((p, None, Some(tf)))
}

/// Run all configured Lean 4 proofs for `repo_root` fail-closed (cache enabled by default).
pub fn run_prove(
    repo_root: &Path,
    spec: &ProjectSpec,
    emit_override: Option<&Path>,
    skip_lean_projects: bool,
) -> ProveOutcome {
    run_prove_with_options(repo_root, spec, emit_override, skip_lean_projects, true)
}

/// Run all configured Lean 4 proofs for `repo_root` fail-closed with cache control.
pub fn run_prove_with_options(
    repo_root: &Path,
    spec: &ProjectSpec,
    emit_override: Option<&Path>,
    skip_lean_projects: bool,
    use_cache: bool,
) -> ProveOutcome {
    let t0 = Instant::now();
    let resolved_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let (layer_edges, scoped_imports, files_checked, total_import_edges, counterexamples) =
        extract_codebase_facts(&resolved_root, spec);

    let has_generated = (spec.proofs.prove_architecture
        && (!spec.architecture.layers.is_empty()
            || !spec.architecture.forbidden_imports.is_empty()))
        || !spec.proofs.state_machines.is_empty()
        || !spec.proofs.policies.is_empty()
        || spec.proofs.ui_uniformity.is_some()
        || spec.proofs.data_relations.is_some();
    let has_custom = !skip_lean_projects && !spec.proofs.lean_projects.is_empty();

    if !has_generated && !has_custom {
        return ProveOutcome {
            exit_code: EXIT_STATIC,
            findings: vec![ProjectFinding {
                rule: "PROOF_NO_OBLIGATIONS".into(),
                category: "proof".into(),
                severity: "error".into(),
                file: None,
                line: None,
                message: "No proof obligations declared in .birkin/config.yaml.".into(),
                remediation: "Declare architecture.layers, forbidden_imports, proofs.state_machines, proofs.policies, proofs.ui_uniformity, proofs.data_relations, or proofs.lean_projects.".into(),
                details: BTreeMap::new(),
            }],
            theorems_proved: Vec::new(),
            axioms_audited: BTreeMap::new(),
            emitted_path: None,
            architecture_dag_proved: false,
            total_import_edges,
            layer_edges_proved: 0,
            forbidden_imports_proved: 0,
            state_machine_ids: Vec::new(),
            policy_ids: Vec::new(),
            ui_uniformity_proved: false,
            data_relations_proved: false,
            custom_projects: Vec::new(),
            files_checked,
            cache_hits: 0,
            prelude_cached: false,
            duration_ms: t0.elapsed().as_millis(),
        };
    }

    let mut findings = counterexamples;
    let mut codes = Vec::new();
    let mut theorems_proved = Vec::new();
    let mut axioms_audited = BTreeMap::new();
    let mut emitted_path: Option<String> = None;
    let mut architecture_dag_proved = false;
    let mut layer_edges_proved = 0usize;
    let mut forbidden_imports_proved = 0usize;
    let mut state_machine_ids = Vec::new();
    let mut policy_ids = Vec::new();
    let mut ui_uniformity_proved = false;
    let mut data_relations_proved = false;
    let mut cache_hits = 0usize;
    let mut prelude_cached = false;

    let ui_facts = spec.proofs.ui_uniformity.as_ref().map(|ui_spec| {
        let (facts, ui_findings) = extract_ui_uniformity_facts(&resolved_root, spec, ui_spec);
        findings.extend(ui_findings);
        facts
    });
    let data_facts = spec.proofs.data_relations.as_ref().map(|dr_spec| {
        let (facts, dr_findings) = extract_data_relations_facts(&resolved_root, spec, dr_spec);
        findings.extend(dr_findings);
        facts
    });

    let wants_emit = emit_override.is_some() || spec.proofs.emit_path.is_some();
    let effective_mem = crate::proof_models::effective_lean_memory_mb(spec.proofs.memory_limit_mb);
    let eff_mem_key = effective_mem.unwrap_or(0);
    let allow_cache = use_cache && cache_enabled(false) && effective_mem.map(|m| m >= 64).unwrap_or(true);
    let prelude_info = if has_generated && !wants_emit && allow_cache {
        ensure_precompiled_prelude(&resolved_root, LEAN_PRELUDE, eff_mem_key, spec.proofs.timeout_seconds).ok()
    } else {
        None
    };
    if let Some((_, _, was_hit)) = &prelude_info {
        prelude_cached = *was_hit;
    }

    let mut custom_projects = Vec::new();
    std::thread::scope(|scope| {
        let mut gen_handle = if has_generated {
            let root_ref = &resolved_root;
            let edges_ref = &layer_edges;
            let imps_ref = &scoped_imports;
            let ui_ref = ui_facts.as_ref();
            let data_ref = data_facts.as_ref();
            let pre_ref = prelude_info.as_ref();
            Some(scope.spawn(move || {
                let inline = pre_ref.is_none();
                let mut g_codes = Vec::new();
                let mut g_findings = Vec::new();
                let mut g_theorems = Vec::new();
                let mut g_axioms = BTreeMap::new();
                let mut g_emitted = None;
                let mut g_hit = false;
                let mut g_meta = (false, 0usize, 0usize, Vec::new(), Vec::new(), false, false);

                match generate_lean_obligation_with_mode(spec, edges_ref, imps_ref, ui_ref, data_ref, inline) {
                    Err(dag_f) => {
                        g_findings.extend(dag_f);
                        g_codes.push(EXIT_STATIC);
                    }
                    Ok(ob) => {
                        g_meta = (
                            ob.architecture_dag_proved,
                            ob.layer_edges_proved,
                            ob.forbidden_imports_proved,
                            ob.state_machine_ids.clone(),
                            ob.policy_ids.clone(),
                            ob.ui_uniformity_proved,
                            ob.data_relations_proved,
                        );
                        let lean_ver = if allow_cache { detect_lean_version_in(root_ref) } else { None };
                        let p_hash = pre_ref.map(|(_, h, _)| h.as_str()).unwrap_or("inline");
                        let ckey = lean_ver.as_deref().map(|v| {
                            generated_obligation_cache_key(
                                v, p_hash, &ob.source,
                                spec.proofs.require_standard_axioms_only,
                                eff_mem_key,
                            )
                        });
                        if let Some(ref key) = ckey {
                            if !wants_emit {
                                if let Some(hit) = lookup_proof_cache(key) {
                                    g_axioms.extend(hit.axioms_audited);
                                    g_theorems.extend(hit.theorems_proved);
                                    g_codes.push(EXIT_PASS);
                                    g_hit = true;
                                    return (g_codes, g_findings, g_theorems, g_axioms, g_emitted, g_hit, g_meta);
                                }
                            }
                        }
                        match write_obligation_file(root_ref, spec, emit_override, &ob.source) {
                            Err(io_f) => {
                                g_findings.push(*io_f);
                                g_codes.push(EXIT_TOOL_ERROR);
                            }
                            Ok((lean_path, emitted, _tmp_guard)) => {
                                g_emitted = emitted;
                                let mut lean_args: Vec<String> = effective_mem
                                    .map(|mb| vec!["-M".into(), mb.to_string()])
                                    .unwrap_or_default();
                                lean_args.push(lean_path.to_string_lossy().into_owned());
                                let refs: Vec<&str> = lean_args.iter().map(String::as_str).collect();
                                let lp_val = pre_ref.map(|(dir, _, _)| {
                                    let mut paths = vec![dir.clone()];
                                    if let Some(existing) = std::env::var_os("LEAN_PATH") {
                                        paths.extend(std::env::split_paths(&existing).filter(|p| !p.as_os_str().is_empty()));
                                    }
                                    std::env::join_paths(&paths)
                                        .map(|os| os.to_string_lossy().into_owned())
                                        .unwrap_or_else(|_| dir.to_string_lossy().into_owned())
                                });
                                let env_vec: Vec<(&str, &str)> = lp_val.as_deref().map(|v| vec![("LEAN_PATH", v)]).unwrap_or_default();
                                match run_lean_process_with_env("lean", &refs, root_ref, None, spec.proofs.timeout_seconds, &env_vec) {
                                    ProcResult::Finished { ok: true, stdout, .. } => {
                                        let parsed = parse_print_axioms(&stdout);
                                        let before = g_findings.len();
                                        audit_axioms(&ob.theorems, &parsed, spec.proofs.require_standard_axioms_only, &mut g_findings);
                                        let ok_ax = g_findings.len() == before;
                                        g_axioms.extend(parsed);
                                        g_theorems.extend(ob.theorems);
                                        g_codes.push(EXIT_PASS);
                                        if ok_ax {
                                            if let (Some(ref key), Some(ref ver)) = (&ckey, &lean_ver) {
                                                store_proof_cache(key, ver, &g_theorems, &g_axioms);
                                            }
                                        }
                                    }
                                    ProcResult::Finished { code: ec, stdout, stderr, .. } => {
                                        g_codes.push(EXIT_STATIC);
                                        g_findings.push(ProjectFinding {
                                            rule: "PROOF_KERNEL_REJECTED".into(),
                                            category: "proof".into(),
                                            severity: "error".into(),
                                            file: g_emitted.clone(),
                                            line: None,
                                            message: format!("Lean 4 kernel rejected proof obligation (exit {ec}): {}", summarize_lean_errors(&stdout, &stderr, 500)),
                                            remediation: "Fix the violated architectural, state-machine, or policy invariant and re-run `birkin prove`.".into(),
                                            details: BTreeMap::new(),
                                        });
                                    }
                                    ProcResult::TimedOut { .. } => {
                                        g_codes.push(EXIT_STATIC);
                                        g_findings.push(ProjectFinding {
                                            rule: "PROOF_LEAN_TIMEOUT".into(),
                                            category: "proof".into(),
                                            severity: "error".into(),
                                            file: g_emitted.clone(),
                                            line: None,
                                            message: format!("Lean 4 kernel verification timed out after {}s.", spec.proofs.timeout_seconds),
                                            remediation: "Raise proofs.timeout_seconds or simplify large rule sets.".into(),
                                            details: BTreeMap::new(),
                                        });
                                    }
                                    ProcResult::NotFound(msg) | ProcResult::SpawnError(msg) => {
                                        g_codes.push(EXIT_TOOL_ERROR);
                                        g_findings.push(ProjectFinding {
                                            rule: "PROOF_LEAN_TOOLCHAIN_MISSING".into(),
                                            category: "proof".into(),
                                            severity: "error".into(),
                                            file: None,
                                            line: None,
                                            message: msg,
                                            remediation: "Install Lean 4 via `elan` so `lean` is available on PATH.".into(),
                                            details: BTreeMap::new(),
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                (g_codes, g_findings, g_theorems, g_axioms, g_emitted, g_hit, g_meta)
            }))
        } else {
            None
        };

        // When emitting a generated Lean file, wait for it before starting custom Lake builds
        // so custom projects importing the emitted module never observe a missing/partial file.
        let mut gen_result = if wants_emit {
            gen_handle.take().map(|gh| gh.join())
        } else {
            None
        };

        let mut custom_handles = Vec::new();
        if has_custom {
            // Group custom Lean projects by canonical dir so entries sharing a Lake directory
            // run sequentially while distinct directories still verify in parallel.
            let mut by_dir: BTreeMap<PathBuf, Vec<&crate::proof_models::LeanProjectSpec>> = BTreeMap::new();
            for lp in &spec.proofs.lean_projects {
                let raw_dir = resolved_root.join(&lp.dir);
                let dir_key = fs::canonicalize(&raw_dir).unwrap_or(raw_dir);
                by_dir.entry(dir_key).or_default().push(lp);
            }
            for (_dir_key, group) in by_dir {
                let root_ref = &resolved_root;
                let names: Vec<String> = group.iter().map(|lp| lp.name.clone()).collect();
                let handle = scope.spawn(move || {
                    let mut out = Vec::with_capacity(group.len());
                    for lp in group {
                        let mut p_ax = BTreeMap::new();
                        let mut p_th = Vec::new();
                        let (c, mut pf, mut meta) = verify_lean_project_with_cache(root_ref, lp, spec, &mut p_ax, &mut p_th, use_cache);
                        let binding_f = audit_lean_project_bindings(root_ref, lp, spec.proofs.require_bound_specs, spec.proofs.timeout_seconds);
                        if binding_f.iter().any(|f| f.severity == "error") {
                            meta["status"] = "FAIL".into();
                        }
                        pf.extend(binding_f);
                        out.push((c, pf, meta, p_ax, p_th));
                    }
                    out
                });
                custom_handles.push((names, handle));
            }
        }

        if gen_result.is_none() {
            gen_result = gen_handle.take().map(|gh| gh.join());
        }
        if let Some(res) = gen_result {
            match res {
                Ok((gc, gf, gt, ga, ge, ghit, gm)) => {
                    codes.extend(gc);
                    findings.extend(gf);
                    theorems_proved.extend(gt);
                    axioms_audited.extend(ga);
                    emitted_path = ge;
                    if ghit { cache_hits += 1; }
                    architecture_dag_proved = gm.0;
                    layer_edges_proved = gm.1;
                    forbidden_imports_proved = gm.2;
                    state_machine_ids = gm.3;
                    policy_ids = gm.4;
                    ui_uniformity_proved = gm.5;
                    data_relations_proved = gm.6;
                }
                Err(_) => {
                    codes.push(EXIT_TOOL_ERROR);
                    findings.push(ProjectFinding {
                        rule: "PROOF_WORKER_PANIC".into(), category: "proof".into(), severity: "error".into(),
                        file: None, line: None,
                        message: "Generated Lean proof worker panicked unexpectedly.".into(),
                        remediation: "Re-run `birkin prove --no-cache` and inspect stack trace.".into(),
                        details: BTreeMap::new(),
                    });
                }
            }
        }
        for (names, ch) in custom_handles {
            match ch.join() {
                Ok(batch) => {
                    for (c, pf, meta, pa, pt) in batch {
                        codes.push(c);
                        findings.extend(pf);
                        if meta["cached"].as_bool().unwrap_or(false) { cache_hits += 1; }
                        axioms_audited.extend(pa);
                        theorems_proved.extend(pt);
                        custom_projects.push(meta);
                    }
                }
                Err(_) => {
                    codes.push(EXIT_TOOL_ERROR);
                    let joined = names.join(",");
                    findings.push(ProjectFinding {
                        rule: format!("PROOF_WORKER_PANIC:{joined}"), category: "proof".into(), severity: "error".into(),
                        file: None, line: None,
                        message: format!("Custom Lean project worker '{joined}' panicked unexpectedly."),
                        remediation: "Re-run `birkin prove --no-cache` and inspect stack trace.".into(),
                        details: BTreeMap::new(),
                    });
                }
            }
        }
    });

    if findings.iter().any(|f| f.severity == "error") {
        codes.push(EXIT_STATIC);
    }
    let exit_code = combine_exit_codes(&codes);

    ProveOutcome {
        exit_code,
        findings,
        theorems_proved,
        axioms_audited,
        emitted_path,
        architecture_dag_proved,
        total_import_edges,
        layer_edges_proved,
        forbidden_imports_proved,
        state_machine_ids,
        policy_ids,
        ui_uniformity_proved,
        data_relations_proved,
        custom_projects,
        files_checked,
        cache_hits,
        prelude_cached,
        duration_ms: t0.elapsed().as_millis(),
    }
}
