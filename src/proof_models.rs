//! Strict fail-closed models for per-repository formal proof obligations (`proofs:` in `.birkin/config.yaml`).

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

fn default_true() -> bool {
    true
}

fn default_proof_timeout() -> u64 {
    120
}

pub const DEFAULT_LEAN_MEMORY_MB: u64 = 4096;

fn default_proof_memory_mb() -> u64 {
    DEFAULT_LEAN_MEMORY_MB
}

/// Resolve the effective Lean 4 `-M` memory limit (in MiB).
///
/// Precedence: `BIRKIN_LEAN_MEMORY_MB` env var (if valid integer) > `configured_mb`.
/// A resolved value of `0` disables `-M` (unlimited).
pub fn effective_lean_memory_mb(configured_mb: u64) -> Option<u64> {
    if let Ok(raw) = std::env::var("BIRKIN_LEAN_MEMORY_MB") {
        if let Ok(parsed) = raw.trim().parse::<u64>() {
            return (parsed > 0).then_some(parsed);
        }
    }
    (configured_mb > 0).then_some(configured_mb)
}

/// Build Lean 4 CLI flags enforcing the memory limit (`["-M", "<MiB>"]`), or empty if unlimited.
pub fn lean_memory_args(configured_mb: u64) -> Vec<String> {
    match effective_lean_memory_mb(configured_mb) {
        Some(mb) => vec!["-M".into(), mb.to_string()],
        None => Vec::new(),
    }
}

fn default_lean_dir() -> String {
    ".".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StateTransitionSpec {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ForbiddenTransitionSpec {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReversiblePairSpec {
    pub forward: String,
    pub backward: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StateMachineSpec {
    pub id: String,
    pub states: Vec<String>,
    pub initial: String,
    #[serde(default)]
    pub terminal: Vec<String>,
    #[serde(default)]
    pub transitions: Vec<StateTransitionSpec>,
    #[serde(default)]
    pub forbidden_transitions: Vec<ForbiddenTransitionSpec>,
    #[serde(default)]
    pub reversible_pairs: Vec<ReversiblePairSpec>,
    #[serde(default = "default_true")]
    pub require_terminal_sink: bool,
    #[serde(default = "default_true")]
    pub require_all_states_reachable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PolicyProofSpec {
    pub id: String,
    #[serde(default)]
    pub deny_patterns: Vec<String>,
    #[serde(default)]
    pub allow_patterns: Vec<String>,
    #[serde(default)]
    pub must_deny: Vec<String>,
    #[serde(default)]
    pub must_allow: Vec<String>,
    #[serde(default = "default_true")]
    pub require_deny_dominance: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LeanProjectSpec {
    pub name: String,
    #[serde(default = "default_lean_dir")]
    pub dir: String,
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub theorems: Vec<String>,
    #[serde(default)]
    pub bindings: Vec<String>,
    #[serde(default)]
    pub parity_cmd: Option<String>,
    #[serde(default)]
    pub allow_abstract: bool,
}

fn default_min_kill_rate_pct() -> u32 {
    100
}

fn default_falsify_timeout() -> u64 {
    120
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FalsifyTargetSpec {
    pub id: String,
    pub file: String,
    pub find: String,
    pub replace: String,
    #[serde(default)]
    pub verify_cmd: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FalsifySpec {
    #[serde(default)]
    pub verify_cmd: Option<String>,
    #[serde(default = "default_min_kill_rate_pct")]
    pub min_kill_rate_pct: u32,
    #[serde(default = "default_falsify_timeout")]
    pub timeout_seconds: u64,
    #[serde(default)]
    pub targets: Vec<FalsifyTargetSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UiRenderedAuditSpec {
    pub report_path: String,
    #[serde(default)]
    pub fingerprint_globs: Vec<String>,
    #[serde(default)]
    pub required_routes: Vec<String>,
    #[serde(default = "default_min_text_contrast_x100")]
    pub min_text_contrast_x100: u32,
    #[serde(default = "default_min_surface_contrast_x100")]
    pub min_surface_contrast_x100: u32,
    #[serde(default = "default_max_surface_contrast_x100")]
    pub max_surface_contrast_x100: u32,
    #[serde(default = "default_max_xs_text_pct")]
    pub max_xs_text_pct: u32,
    #[serde(default = "default_max_bordered_boxes")]
    pub max_bordered_boxes: u32,
    #[serde(default = "default_max_filter_chips")]
    pub max_filter_chips: u32,
    #[serde(default = "default_max_meta_per_item")]
    pub max_meta_per_item: u32,
    #[serde(default = "default_max_circle_indicators")]
    pub max_circle_indicators: u32,
    #[serde(default = "default_max_clipped_titles")]
    pub max_clipped_titles: u32,
    #[serde(default = "default_max_mobile_overflow_px")]
    pub max_mobile_overflow_px: u32,
    #[serde(default = "default_max_load_more_buttons")]
    pub max_load_more_buttons: u32,
    #[serde(default = "default_max_dialog_misaligned")]
    pub max_dialog_misaligned: u32,
    #[serde(default = "default_min_row_height_px")]
    pub min_row_height_px: u32,
    #[serde(default = "default_min_body_line_height_x100")]
    pub min_body_line_height_x100: u32,
    #[serde(default = "default_min_fixture_items")]
    pub min_fixture_items: u32,
    #[serde(default)]
    pub visual_entity_routes: Vec<String>,
    #[serde(default = "default_min_visual_media_px")]
    pub min_visual_media_px: u32,
    #[serde(default = "default_min_visual_media_items")]
    pub min_visual_media_items: u32,
    #[serde(default = "default_min_media_coverage_pct")]
    pub min_media_coverage_pct: u32,
    #[serde(default = "default_true")]
    pub require_loaded_images_on_visual_routes: bool,
    #[serde(default)]
    pub max_header_badges: Option<u32>,
    #[serde(default)]
    pub warn_max_primary_table_top_y_pct: Option<u32>,
    #[serde(default)]
    pub warn_max_duplicate_status_tokens: Option<u32>,
}

fn default_min_text_contrast_x100() -> u32 {
    450
}
fn default_min_surface_contrast_x100() -> u32 {
    120
}
fn default_max_surface_contrast_x100() -> u32 {
    260
}
fn default_max_xs_text_pct() -> u32 {
    45
}
fn default_max_bordered_boxes() -> u32 {
    28
}
fn default_max_filter_chips() -> u32 {
    10
}
fn default_max_meta_per_item() -> u32 {
    4
}
fn default_max_circle_indicators() -> u32 {
    0
}
fn default_max_clipped_titles() -> u32 {
    0
}
fn default_max_mobile_overflow_px() -> u32 {
    0
}
fn default_max_load_more_buttons() -> u32 {
    0
}
fn default_max_dialog_misaligned() -> u32 {
    0
}
fn default_min_row_height_px() -> u32 {
    40
}
fn default_min_body_line_height_x100() -> u32 {
    145
}
fn default_min_fixture_items() -> u32 {
    50
}
fn default_min_visual_media_px() -> u32 {
    40
}
fn default_min_visual_media_items() -> u32 {
    1
}
fn default_min_media_coverage_pct() -> u32 {
    80
}
fn default_visual_media_field_markers() -> Vec<String> {
    vec![
        "image_url".to_string(),
        "imageUrl".to_string(),
        "thumbnail_url".to_string(),
        "thumbnailUrl".to_string(),
        "media_url".to_string(),
        "mediaUrl".to_string(),
        "poster_url".to_string(),
        "avatar_url".to_string(),
    ]
}
fn default_visual_media_component_markers() -> Vec<String> {
    vec![
        "<img".to_string(),
        "<ProductMedia".to_string(),
        "<MediaFrame".to_string(),
        "<VisualCard".to_string(),
        "<EntityMedia".to_string(),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UiUniformityProofSpec {
    #[serde(default)]
    pub ui_package: String,
    #[serde(default)]
    pub forbid_local_ui_globs: Vec<String>,
    #[serde(default)]
    pub page_globs: Vec<String>,
    #[serde(default)]
    pub feature_globs: Vec<String>,
    #[serde(default)]
    pub approved_templates: Vec<String>,
    #[serde(default)]
    pub exempt_pages: Vec<String>,
    #[serde(default)]
    pub forbid_components: Vec<String>,
    #[serde(default)]
    pub forbid_badge_tones: Vec<String>,
    #[serde(default = "default_true")]
    pub forbid_manual_refresh: bool,
    #[serde(default = "default_true")]
    pub forbid_load_more_buttons: bool,
    #[serde(default)]
    pub forbid_opacity_dimming: bool,
    #[serde(default)]
    pub forbid_raw_hex_colors: bool,
    #[serde(default)]
    pub forbid_header_badges: bool,
    #[serde(default)]
    pub forbid_filler_empty_copy: bool,
    #[serde(default)]
    pub forbid_jsx_backticks: bool,
    #[serde(default)]
    pub visual_entity_routes: Vec<String>,
    #[serde(default = "default_visual_media_field_markers")]
    pub visual_media_field_markers: Vec<String>,
    #[serde(default = "default_visual_media_component_markers")]
    pub visual_media_component_markers: Vec<String>,
    #[serde(default)]
    pub rendered_audit: Option<UiRenderedAuditSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DataSourceSpec {
    pub id: String,
    #[serde(default)]
    pub module_patterns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DataRouteSpec {
    pub path: String,
    pub kind: String,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub auth_guards: Vec<String>,
    #[serde(default)]
    pub live_sync: bool,
    #[serde(default)]
    pub projector_patterns: Vec<String>,
    #[serde(default)]
    pub public_endpoint: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HardcodedPatternSpec {
    pub id: String,
    #[serde(default)]
    pub globs: Vec<String>,
    pub pattern: String,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DataRelationsProofSpec {
    #[serde(default)]
    pub page_globs: Vec<String>,
    #[serde(default)]
    pub api_globs: Vec<String>,
    #[serde(default)]
    pub client_globs: Vec<String>,
    #[serde(default)]
    pub sources: Vec<DataSourceSpec>,
    #[serde(default)]
    pub routes: Vec<DataRouteSpec>,
    #[serde(default)]
    pub live_sync_markers: Vec<String>,
    #[serde(default = "default_true")]
    pub forbid_frozen_initial_state: bool,
    #[serde(default)]
    pub frozen_state_exemptions: Vec<String>,
    #[serde(default)]
    pub forbid_hardcoded_patterns: Vec<HardcodedPatternSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProofsSpec {
    #[serde(default)]
    pub emit_path: Option<String>,
    #[serde(default = "default_proof_timeout")]
    pub timeout_seconds: u64,
    #[serde(default = "default_proof_memory_mb")]
    pub memory_limit_mb: u64,
    #[serde(default = "default_true")]
    pub require_zero_sorry: bool,
    #[serde(default = "default_true")]
    pub require_standard_axioms_only: bool,
    #[serde(default = "default_true")]
    pub prove_architecture: bool,
    #[serde(default)]
    pub require_bound_specs: bool,
    #[serde(default)]
    pub state_machines: Vec<StateMachineSpec>,
    #[serde(default)]
    pub policies: Vec<PolicyProofSpec>,
    #[serde(default)]
    pub lean_projects: Vec<LeanProjectSpec>,
    #[serde(default)]
    pub ui_uniformity: Option<UiUniformityProofSpec>,
    #[serde(default)]
    pub data_relations: Option<DataRelationsProofSpec>,
    #[serde(default)]
    pub falsify: Option<FalsifySpec>,
}

impl Default for ProofsSpec {
    fn default() -> Self {
        Self {
            emit_path: None,
            timeout_seconds: default_proof_timeout(),
            memory_limit_mb: default_proof_memory_mb(),
            require_zero_sorry: true,
            require_standard_axioms_only: true,
            prove_architecture: true,
            require_bound_specs: false,
            state_machines: Vec::new(),
            policies: Vec::new(),
            lean_projects: Vec::new(),
            ui_uniformity: None,
            data_relations: None,
            falsify: None,
        }
    }
}

impl ProofsSpec {
    /// Fail-closed validation of declarative proof obligations.
    pub fn validate(&self) -> Result<(), String> {
        if self.timeout_seconds == 0 {
            return Err("proofs.timeout_seconds must be a positive integer".into());
        }

        let mut sm_ids: HashSet<&str> = HashSet::new();
        for sm in &self.state_machines {
            let id = sm.id.trim();
            if id.is_empty() {
                return Err("proofs.state_machines[].id must be non-empty".into());
            }
            if !sm_ids.insert(id) {
                return Err(format!("Duplicate proofs.state_machines id '{id}'"));
            }
            if sm.states.is_empty() {
                return Err(format!("State machine '{id}' must declare at least one state"));
            }
            let mut seen_states: HashSet<&str> = HashSet::new();
            for st in &sm.states {
                if st.trim().is_empty() {
                    return Err(format!("State machine '{id}' contains an empty state name"));
                }
                if !seen_states.insert(st.as_str()) {
                    return Err(format!("State machine '{id}' declares duplicate state '{st}'"));
                }
            }
            if sm.initial.trim().is_empty() {
                return Err(format!("State machine '{id}' must declare a non-empty initial state"));
            }
            for pair in &sm.reversible_pairs {
                if pair.forward.trim().is_empty() || pair.backward.trim().is_empty() {
                    return Err(format!(
                        "State machine '{id}' reversible_pairs require non-empty forward and backward labels"
                    ));
                }
            }
        }

        let mut pol_ids: HashSet<&str> = HashSet::new();
        for pol in &self.policies {
            let id = pol.id.trim();
            if id.is_empty() {
                return Err("proofs.policies[].id must be non-empty".into());
            }
            if !pol_ids.insert(id) {
                return Err(format!("Duplicate proofs.policies id '{id}'"));
            }
        }

        let mut lp_names: HashSet<&str> = HashSet::new();
        for lp in &self.lean_projects {
            let name = lp.name.trim();
            if name.is_empty() {
                return Err("proofs.lean_projects[].name must be non-empty".into());
            }
            if !lp_names.insert(name) {
                return Err(format!("Duplicate proofs.lean_projects name '{name}'"));
            }
            if lp.dir.trim().is_empty() {
                return Err(format!("Lean project '{name}' must declare a non-empty dir"));
            }
            if let Some(ref cmd) = lp.parity_cmd {
                if cmd.trim().is_empty() {
                    return Err(format!(
                        "Lean project '{name}' parity_cmd must be non-empty when set"
                    ));
                }
            }
        }

        if let Some(ref falsify) = self.falsify {
            if falsify.min_kill_rate_pct > 100 {
                return Err(format!(
                    "proofs.falsify.min_kill_rate_pct must be between 0 and 100 (got {})",
                    falsify.min_kill_rate_pct
                ));
            }
            if falsify.timeout_seconds == 0 {
                return Err("proofs.falsify.timeout_seconds must be a positive integer".into());
            }
        }

        if let Some(ref ui) = self.ui_uniformity {
            if !ui.page_globs.is_empty() && ui.approved_templates.is_empty() {
                return Err(
                    "proofs.ui_uniformity.approved_templates must be non-empty when page_globs is set"
                        .into(),
                );
            }
            if let Some(ref audit) = ui.rendered_audit {
                if audit.report_path.trim().is_empty() {
                    return Err(
                        "proofs.ui_uniformity.rendered_audit.report_path must be non-empty".into(),
                    );
                }
                if audit.required_routes.is_empty() {
                    return Err(
                        "proofs.ui_uniformity.rendered_audit.required_routes must be non-empty"
                            .into(),
                    );
                }
            }
        }

        if let Some(ref dr) = self.data_relations {
            let mut src_ids: HashSet<&str> = HashSet::new();
            for s in &dr.sources {
                let id = s.id.trim();
                if id.is_empty() {
                    return Err("proofs.data_relations.sources[].id must be non-empty".into());
                }
                if !src_ids.insert(id) {
                    return Err(format!("Duplicate proofs.data_relations source id '{id}'"));
                }
            }
            let mut route_paths: HashSet<&str> = HashSet::new();
            for r in &dr.routes {
                let rp = r.path.trim();
                if rp.is_empty() {
                    return Err("proofs.data_relations.routes[].path must be non-empty".into());
                }
                if !route_paths.insert(rp) {
                    return Err(format!("Duplicate proofs.data_relations route path '{rp}'"));
                }
                if r.kind != "page" && r.kind != "api" {
                    return Err(format!(
                        "proofs.data_relations route '{rp}' kind must be 'page' or 'api', got '{}'",
                        r.kind
                    ));
                }
                for sid in &r.sources {
                    if !src_ids.contains(sid.as_str()) {
                        return Err(format!(
                            "proofs.data_relations route '{rp}' references undeclared source '{sid}'"
                        ));
                    }
                }
            }
            let mut pat_ids: HashSet<&str> = HashSet::new();
            for hp in &dr.forbid_hardcoded_patterns {
                let id = hp.id.trim();
                if id.is_empty() || hp.pattern.trim().is_empty() {
                    return Err(
                        "proofs.data_relations.forbid_hardcoded_patterns require non-empty id and pattern"
                            .into(),
                    );
                }
                if !pat_ids.insert(id) {
                    return Err(format!(
                        "Duplicate proofs.data_relations hardcoded pattern id '{id}'"
                    ));
                }
            }
        }

        Ok(())
    }
}
