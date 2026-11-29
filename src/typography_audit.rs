//! Built-in global multilingual (EN + JA) self-hosted typography & font sensor.
//!
//! Extracts concrete font-loading facts from a Web/UI repository (package.json, CSS, HTML,
//! TS/TSX entrypoints) and delegates admission to the formally verified Lean 4 decision kernel
//! (`BirkinSpec.TypographyContract`, `op: "typography_admit"`).

use crate::config_utils::load_policy;
use crate::constants::default_hermes_home;
use crate::lean_kernel::{invoke_kernel_raw, parse_verdict, KernelVerdict};
use crate::models::RuntimePolicy;
use crate::project_models::{ProjectFinding, ProjectSpec};
use crate::surface_audit::walk_repo_files;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelTypographyRequest {
    pub is_web_ui_repo: bool,
    pub require_self_hosted: bool,
    pub require_latin_font: bool,
    pub require_japanese_font: bool,
    pub has_self_hosted_latin: bool,
    pub has_self_hosted_japanese: bool,
    pub has_font_import_in_entry: bool,
    pub external_font_cdn_count: usize,
    pub body_palt_count: usize,
}

/// Evaluate typography admission directly via the Lean 4 decision kernel.
pub fn eval_typography(req: &KernelTypographyRequest) -> Result<KernelVerdict, String> {
    let payload = json!({
        "op": "typography_admit",
        "is_web_ui_repo": req.is_web_ui_repo,
        "require_self_hosted": req.require_self_hosted,
        "require_latin_font": req.require_latin_font,
        "require_japanese_font": req.require_japanese_font,
        "has_self_hosted_latin": req.has_self_hosted_latin,
        "has_self_hosted_japanese": req.has_self_hosted_japanese,
        "has_font_import_in_entry": req.has_font_import_in_entry,
        "external_font_cdn_count": req.external_font_cdn_count,
        "body_palt_count": req.body_palt_count,
    });
    let (bin, resp) = invoke_kernel_raw(&payload)?;
    parse_verdict(&bin, &resp)
}

fn load_global_policy() -> Result<Option<RuntimePolicy>, String> {
    let policy_path = env::var("BIRKIN_POLICY_PATH")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| default_hermes_home().join("birkin-policy.yaml"));
    if !policy_path.is_file() {
        return Ok(None);
    }
    load_policy(&policy_path).map(Some)
}

fn is_source_or_style_file(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    if low.starts_with("tests/")
        || low.starts_with("test/")
        || low.starts_with("scripts/")
        || low.contains(".test.")
        || low.contains(".spec.")
        || low.contains("/__tests__/")
    {
        return false;
    }
    low.ends_with(".css")
        || low.ends_with(".scss")
        || low.ends_with(".ts")
        || low.ends_with(".tsx")
        || low.ends_with(".js")
        || low.ends_with(".jsx")
        || low.ends_with(".html")
        || low.ends_with(".vue")
        || low.ends_with(".svelte")
}

fn is_latin_font_dep(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    if !(low.starts_with("@fontsource/") || low.starts_with("@fontsource-variable/")) {
        return false;
    }
    !is_japanese_font_dep(&low)
        && !low.contains("noto-sans-kr")
        && !low.contains("noto-sans-sc")
        && !low.contains("noto-sans-tc")
        && !low.contains("arabic")
        && !low.contains("devanagari")
        && !low.contains("thai")
}

fn is_japanese_font_dep(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    (low.starts_with("@fontsource/") || low.starts_with("@fontsource-variable/"))
        && (low.contains("-jp")
            || low.contains("biz-udp")
            || low.contains("shippori")
            || low.contains("m-plus")
            || low.contains("zen-kaku")
            || low.contains("zen-maru")
            || low.contains("klee-one")
            || low.contains("kosugi")
            || low.contains("sawarabi")
            || low.contains("line-seed-jp"))
}

fn scan_package_json_fonts(repo_root: &Path) -> (bool, bool) {
    let pkg_path = repo_root.join("package.json");
    let Ok(raw) = fs::read_to_string(pkg_path) else {
        return (false, false);
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return (false, false);
    };
    let mut has_latin = false;
    let mut has_jp = false;
    for section in ["dependencies", "devDependencies", "peerDependencies"] {
        if let Some(map) = val.get(section).and_then(Value::as_object) {
            for dep in map.keys() {
                if is_latin_font_dep(dep) {
                    has_latin = true;
                }
                if is_japanese_font_dep(dep) {
                    has_jp = true;
                }
            }
        }
    }
    (has_latin, has_jp)
}

fn scan_css_body_palt(raw: &str) -> Vec<usize> {
    let palt_re = Regex::new(r#"(?i)font-feature-settings\s*:[^;]*["']palt["']"#).unwrap();
    let heading_re = Regex::new(r"(?i)\b(?:h[1-6]|heading|title)\b").unwrap();
    let mut hits = Vec::new();
    let lines: Vec<&str> = raw.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        if !palt_re.is_match(line) {
            continue;
        }
        let start = idx.saturating_sub(8);
        let ctx = lines[start..=idx].join(" ");
        if !heading_re.is_match(&ctx) {
            hits.push(idx + 1);
        }
    }
    hits
}

/// Extract concrete typography facts and evaluate them through the Lean 4 decision kernel.
pub fn audit_web_ui_typography(
    repo_root: &Path,
    spec: &ProjectSpec,
    require_self_hosted: bool,
    required_scripts: &[String],
) -> Vec<ProjectFinding> {
    let (mut has_latin, mut has_jp) = scan_package_json_fonts(repo_root);
    let mut has_font_import = false;
    let mut cdn_hits: Vec<(String, usize, String)> = Vec::new();
    let mut palt_hits: Vec<(String, usize)> = Vec::new();

    let cdn_re = Regex::new(
        r"(?i)https?://(?:fonts\.googleapis\.com|fonts\.gstatic\.com|use\.typekit\.net|fonts\.bunny\.net|fast\.fonts\.net)",
    )
    .unwrap();
    let fontsource_import_re =
        Regex::new(r#"@fontsource(?:-variable)?/([a-z0-9-]+)"#).unwrap();
    let local_font_face_re =
        Regex::new(r"(?i)@font-face\b|next/font/local").unwrap();

    for (path, rel) in walk_repo_files(repo_root, &spec.project.exclude_globs) {
        if !is_source_or_style_file(&rel) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        for (idx, line) in raw.lines().enumerate() {
            if let Some(m) = cdn_re.find(line) {
                cdn_hits.push((rel.clone(), idx + 1, m.as_str().to_string()));
            }
            for cap in fontsource_import_re.captures_iter(line) {
                has_font_import = true;
                let pkg = format!("@fontsource/{}", &cap[1]);
                if is_latin_font_dep(&pkg) {
                    has_latin = true;
                }
                if is_japanese_font_dep(&pkg) {
                    has_jp = true;
                }
            }
        }
        if local_font_face_re.is_match(&raw) {
            has_font_import = true;
            has_latin = true;
            let low = raw.to_ascii_lowercase();
            if low.contains("jp")
                || low.contains("japanese")
                || low.contains("biz")
                || low.contains("mincho")
                || low.contains("gothic")
            {
                has_jp = true;
            }
        }
        if rel.ends_with(".css") || rel.ends_with(".scss") {
            for line_num in scan_css_body_palt(&raw) {
                palt_hits.push((rel.clone(), line_num));
            }
        }
    }

    let req_latin = required_scripts
        .iter()
        .any(|s| matches!(s.to_ascii_lowercase().as_str(), "latin" | "en" | "english"));
    let req_jp = required_scripts
        .iter()
        .any(|s| matches!(s.to_ascii_lowercase().as_str(), "japanese" | "ja" | "jp"));

    let kreq = KernelTypographyRequest {
        is_web_ui_repo: true,
        require_self_hosted,
        require_latin_font: req_latin,
        require_japanese_font: req_jp,
        has_self_hosted_latin: has_latin,
        has_self_hosted_japanese: has_jp,
        has_font_import_in_entry: has_font_import,
        external_font_cdn_count: cdn_hits.len(),
        body_palt_count: palt_hits.len(),
    };

    let mut findings = Vec::new();
    match eval_typography(&kreq) {
        Ok(verdict) if verdict.admitted => return findings,
        Ok(verdict) => {
            for (file, line, url) in &cdn_hits {
                let mut details = BTreeMap::new();
                details.insert("url".into(), json!(url));
                findings.push(ProjectFinding {
                    rule: "UI_EXTERNAL_FONT_CDN".into(),
                    category: "invariant".into(),
                    severity: "error".into(),
                    file: Some(file.clone()),
                    line: Some(*line),
                    message: format!("External font CDN '{url}' referenced in {file}:{line}."),
                    remediation: "Self-host fonts via @fontsource* (e.g. @fontsource-variable/inter, @fontsource/ibm-plex-sans-jp) or local @font-face instead of external CDNs.".into(),
                    details,
                });
            }
            for (file, line) in &palt_hits {
                findings.push(ProjectFinding {
                    rule: "UI_BODY_PALT_FORBIDDEN".into(),
                    category: "invariant".into(),
                    severity: "error".into(),
                    file: Some(file.clone()),
                    line: Some(*line),
                    message: format!("Proportional metrics ('palt') applied outside heading selectors in {file}:{line}."),
                    remediation: "Restrict `font-feature-settings: \"palt\" 1` to headings (h1-h3) so Japanese body punctuation rhythm is preserved.".into(),
                    details: BTreeMap::new(),
                });
            }
            for reason in &verdict.reasons {
                if reason.starts_with("[UI_EXTERNAL_FONT_CDN]")
                    || reason.starts_with("[UI_BODY_PALT_FORBIDDEN]")
                {
                    continue;
                }
                let rule = if reason.starts_with("[UI_SELF_HOSTED_JAPANESE_FONT_MISSING]") {
                    "UI_SELF_HOSTED_JAPANESE_FONT_MISSING"
                } else if reason.starts_with("[UI_SELF_HOSTED_LATIN_FONT_MISSING]") {
                    "UI_SELF_HOSTED_LATIN_FONT_MISSING"
                } else {
                    "UI_FONT_IMPORT_MISSING"
                };
                let mut details = BTreeMap::new();
                details.insert("kernel".into(), json!(verdict.kernel_bin));
                findings.push(ProjectFinding {
                    rule: rule.into(),
                    category: "invariant".into(),
                    severity: "error".into(),
                    file: Some("package.json".into()),
                    line: None,
                    message: reason.clone(),
                    remediation: "Install and import self-hosted EN + JA fonts (e.g. `@fontsource-variable/inter` or `@fontsource-variable/ibm-plex-sans`, `@fontsource/ibm-plex-sans-jp` or `@fontsource/biz-udpgothic`, and `@fontsource-variable/jetbrains-mono`) in your CSS/TS entry.".into(),
                    details,
                });
            }
        }
        Err(err) => {
            findings.push(ProjectFinding {
                rule: "UI_TYPOGRAPHY_KERNEL_ERROR".into(),
                category: "invariant".into(),
                severity: "error".into(),
                file: Some(".birkin/config.yaml".into()),
                line: None,
                message: format!("Fail-closed: Lean typography kernel unavailable ({err})."),
                remediation: "Build and install `birkin-kernel` alongside `birkin`.".into(),
                details: BTreeMap::new(),
            });
        }
    }
    findings
}

/// Runs `audit_web_ui_typography` using global `birkin-policy.yaml` settings.
pub fn audit_global_web_ui_typography(repo_root: &Path, spec: &ProjectSpec) -> Vec<ProjectFinding> {
    match load_global_policy() {
        Ok(Some(policy)) => audit_web_ui_typography(
            repo_root,
            spec,
            policy.runtime_guards.require_self_hosted_fonts,
            &policy.runtime_guards.required_font_scripts,
        ),
        Ok(None) => audit_web_ui_typography(repo_root, spec, false, &[]),
        Err(err) => vec![ProjectFinding {
            rule: "UI_TYPOGRAPHY_POLICY_ERROR".into(),
            category: "invariant".into(),
            severity: "error".into(),
            file: None,
            line: None,
            message: format!("Fail-closed: could not load global Birkin policy ({err})."),
            remediation: "Fix invalid YAML or schema keys in global birkin-policy.yaml.".into(),
            details: BTreeMap::new(),
        }],
    }
}
