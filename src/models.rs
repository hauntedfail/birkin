//! Data models and fail-closed Hermes runtime policy schema for Birkin.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub rule: String,
    #[serde(default = "default_error_severity")]
    pub severity: String,
    pub layer: String,
    pub message: String,
    pub remediation: String,
    #[serde(default)]
    pub details: BTreeMap<String, Value>,
}

fn default_error_severity() -> String { "error".to_string() }
fn default_true() -> bool { true }
fn default_version() -> u32 { 1 }
fn default_forbidden_patterns() -> Vec<String> { vec!["*opus*".to_string(), "*claude-opus*".to_string()] }
fn default_threshold_min() -> f64 { 0.1 }
fn default_threshold_max() -> f64 { 0.95 }
fn default_live_timeout() -> f64 { 10.0 }
fn default_skill_patterns() -> Vec<String> {
    vec!["*-hub".into(), "*-hub-*".into(), "hub".into(), "*software-process*".into()]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FallbackEntry {
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub model: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FallbackPolicy {
    #[serde(default)]
    pub allowed: Vec<FallbackEntry>,
    #[serde(default = "default_forbidden_patterns")]
    pub forbidden_patterns: Vec<String>,
    #[serde(default = "default_true")]
    pub require_explicit_list: bool,
    #[serde(default = "default_true")]
    pub forbid_legacy_fallback_model: bool,
    #[serde(default = "default_true")]
    pub enforce_forbidden_globally: bool,
}

impl Default for FallbackPolicy {
    fn default() -> Self {
        Self {
            allowed: Vec::new(),
            forbidden_patterns: default_forbidden_patterns(),
            require_explicit_list: true,
            forbid_legacy_fallback_model: true,
            enforce_forbidden_globally: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProviderInvariantsPolicy {
    #[serde(default = "default_true")]
    pub require_context_length_for_default: bool,
    #[serde(default = "default_true")]
    pub require_auxiliary_models_declared: bool,
    #[serde(default = "default_true")]
    pub require_key_env_present: bool,
}

impl Default for ProviderInvariantsPolicy {
    fn default() -> Self {
        Self {
            require_context_length_for_default: true,
            require_auxiliary_models_declared: true,
            require_key_env_present: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CompressionInvariantsPolicy {
    #[serde(default = "default_threshold_min")]
    pub threshold_min: f64,
    #[serde(default = "default_threshold_max")]
    pub threshold_max: f64,
    #[serde(default = "default_true")]
    pub require_target_ratio_lt_threshold: bool,
}

impl Default for CompressionInvariantsPolicy {
    fn default() -> Self {
        Self {
            threshold_min: default_threshold_min(),
            threshold_max: default_threshold_max(),
            require_target_ratio_lt_threshold: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LiveContractPolicy {
    #[serde(default = "default_live_timeout")]
    pub timeout_seconds: f64,
    #[serde(default = "default_true")]
    pub require_catalog_context_length_coverage: bool,
}

impl Default for LiveContractPolicy {
    fn default() -> Self {
        Self {
            timeout_seconds: default_live_timeout(),
            require_catalog_context_length_coverage: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DriftInvariantsPolicy {
    #[serde(default = "default_true")]
    pub check_config_mtime_vs_gateway_start: bool,
    #[serde(default = "default_true")]
    pub check_env_mtime_vs_gateway_start: bool,
    #[serde(default = "default_true")]
    pub check_code_sha_vs_repo_head: bool,
}

impl Default for DriftInvariantsPolicy {
    fn default() -> Self {
        Self {
            check_config_mtime_vs_gateway_start: true,
            check_env_mtime_vs_gateway_start: true,
            check_code_sha_vs_repo_head: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SkillsInvariantsPolicy {
    #[serde(default = "default_skill_patterns")]
    pub forbidden_name_patterns: Vec<String>,
}

impl Default for SkillsInvariantsPolicy {
    fn default() -> Self {
        Self {
            forbidden_name_patterns: default_skill_patterns(),
        }
    }
}

fn default_protected_branches() -> Vec<String> {
    vec!["main".to_string(), "master".to_string()]
}

fn default_font_scripts() -> Vec<String> {
    vec!["latin".to_string(), "japanese".to_string()]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeGuardsPolicy {
    #[serde(default)]
    pub require_birkin_plugin_enabled: bool,
    #[serde(default)]
    pub require_verify_on_stop: bool,
    #[serde(default)]
    pub forbid_approvals_deny_patterns: Vec<String>,
    #[serde(default)]
    pub forbid_public_surface_tokens: Vec<String>,
    #[serde(default)]
    pub require_pr_workflow: bool,
    #[serde(default = "default_protected_branches")]
    pub protected_branches: Vec<String>,
    #[serde(default)]
    pub require_git_pre_push_hook: bool,
    #[serde(default)]
    pub require_self_hosted_fonts: bool,
    #[serde(default = "default_font_scripts")]
    pub required_font_scripts: Vec<String>,
}

impl Default for RuntimeGuardsPolicy {
    fn default() -> Self {
        Self {
            require_birkin_plugin_enabled: false,
            require_verify_on_stop: false,
            forbid_approvals_deny_patterns: Vec::new(),
            forbid_public_surface_tokens: Vec::new(),
            require_pr_workflow: false,
            protected_branches: default_protected_branches(),
            require_git_pre_push_hook: false,
            require_self_hosted_fonts: false,
            required_font_scripts: default_font_scripts(),
        }
    }
}

fn default_visual_entity_route_keywords() -> Vec<String> {
    vec![
        "purchase".to_string(),
        "wishlist".to_string(),
        "order".to_string(),
        "product".to_string(),
        "catalog".to_string(),
        "shop".to_string(),
        "store".to_string(),
        "gallery".to_string(),
        "media".to_string(),
    ]
}

fn default_min_visual_media_px() -> u32 {
    64
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UiPhilosophyPolicy {
    #[serde(default = "default_true")]
    pub enforce_global_ui_philosophy: bool,
    #[serde(default = "default_true")]
    pub require_design_system_spec: bool,
    #[serde(default = "default_true")]
    pub require_browser_ui_verify: bool,
    #[serde(default = "default_true")]
    pub forbid_native_dialogs: bool,
    #[serde(default = "default_true")]
    pub forbid_ai_slop_ui: bool,
    #[serde(default = "default_true")]
    pub require_visual_entity_media_declarations: bool,
    #[serde(default = "default_visual_entity_route_keywords")]
    pub visual_entity_route_keywords: Vec<String>,
    #[serde(default = "default_min_visual_media_px")]
    pub min_visual_media_px: u32,
    #[serde(default)]
    pub headless_host: bool,
}

impl Default for UiPhilosophyPolicy {
    fn default() -> Self {
        Self {
            enforce_global_ui_philosophy: true,
            require_design_system_spec: true,
            require_browser_ui_verify: true,
            forbid_native_dialogs: true,
            forbid_ai_slop_ui: true,
            require_visual_entity_media_declarations: true,
            visual_entity_route_keywords: default_visual_entity_route_keywords(),
            min_visual_media_px: default_min_visual_media_px(),
            headless_host: false,
        }
    }
}

fn default_max_gateway_notify_interval_seconds() -> u32 {
    180
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LiveCadencePolicy {
    #[serde(default)]
    pub enforce_live_cadence: bool,
    #[serde(default = "default_true")]
    pub require_streaming_enabled: bool,
    #[serde(default = "default_true")]
    pub require_display_streaming: bool,
    #[serde(default = "default_true")]
    pub require_interim_assistant_messages: bool,
    #[serde(default = "default_true")]
    pub require_show_commentary: bool,
    #[serde(default = "default_true")]
    pub require_tool_progress_enabled: bool,
    #[serde(default = "default_true")]
    pub require_long_running_notifications: bool,
    #[serde(default = "default_max_gateway_notify_interval_seconds")]
    pub max_gateway_notify_interval_seconds: u32,
}

impl Default for LiveCadencePolicy {
    fn default() -> Self {
        Self {
            enforce_live_cadence: false,
            require_streaming_enabled: true,
            require_display_streaming: true,
            require_interim_assistant_messages: true,
            require_show_commentary: true,
            require_tool_progress_enabled: true,
            require_long_running_notifications: true,
            max_gateway_notify_interval_seconds: default_max_gateway_notify_interval_seconds(),
        }
    }
}

fn default_min_index_desc_limit() -> u32 {
    120
}

fn default_max_index_desc_limit() -> u32 {
    240
}

fn default_max_auto_load_skills() -> u32 {
    3
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SkillRoutingPolicy {
    #[serde(default)]
    pub enforce_skill_routing: bool,
    #[serde(default = "default_min_index_desc_limit")]
    pub min_index_desc_limit: u32,
    #[serde(default = "default_max_index_desc_limit")]
    pub max_index_desc_limit: u32,
    #[serde(default = "default_max_auto_load_skills")]
    pub max_auto_load_skills: u32,
    #[serde(default = "default_true")]
    pub require_plugin_skill_hooks: bool,
}

impl Default for SkillRoutingPolicy {
    fn default() -> Self {
        Self {
            enforce_skill_routing: false,
            min_index_desc_limit: default_min_index_desc_limit(),
            max_index_desc_limit: default_max_index_desc_limit(),
            max_auto_load_skills: default_max_auto_load_skills(),
            require_plugin_skill_hooks: true,
        }
    }
}

fn default_max_inline_edit_files() -> u32 {
    3
}

fn default_max_inline_subsystems() -> u32 {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LoopEnforcementPolicy {
    #[serde(default)]
    pub enforce_loop_gates: bool,
    #[serde(default = "default_true")]
    pub require_birkin_spec_on_edit: bool,
    #[serde(default = "default_true")]
    pub enforce_orchestration_gate: bool,
    #[serde(default = "default_max_inline_edit_files")]
    pub max_inline_edit_files: u32,
    #[serde(default = "default_max_inline_subsystems")]
    pub max_inline_subsystems: u32,
    #[serde(default = "default_true")]
    pub enforce_global_backend_floor: bool,
    #[serde(default = "default_true")]
    pub require_plugin_loop_hooks: bool,
}

impl Default for LoopEnforcementPolicy {
    fn default() -> Self {
        Self {
            enforce_loop_gates: false,
            require_birkin_spec_on_edit: true,
            enforce_orchestration_gate: true,
            max_inline_edit_files: default_max_inline_edit_files(),
            max_inline_subsystems: default_max_inline_subsystems(),
            enforce_global_backend_floor: true,
            require_plugin_loop_hooks: true,
        }
    }
}

fn default_max_bounce_cap() -> u32 {
    3
}

fn default_exact_repeat_threshold() -> u32 {
    2
}

fn default_same_target_fail_threshold() -> u32 {
    3
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AutonomyGuardPolicy {
    #[serde(default)]
    pub enforce_autonomy_stop: bool,
    #[serde(default = "default_max_bounce_cap")]
    pub max_bounce_cap: u32,
    #[serde(default = "default_exact_repeat_threshold")]
    pub exact_repeat_threshold: u32,
    #[serde(default = "default_same_target_fail_threshold")]
    pub same_target_fail_threshold: u32,
    #[serde(default = "default_true")]
    pub require_plugin_rewind_hooks: bool,
}

impl Default for AutonomyGuardPolicy {
    fn default() -> Self {
        Self {
            enforce_autonomy_stop: false,
            max_bounce_cap: default_max_bounce_cap(),
            exact_repeat_threshold: default_exact_repeat_threshold(),
            same_target_fail_threshold: default_same_target_fail_threshold(),
            require_plugin_rewind_hooks: true,
        }
    }
}

fn default_max_parallel_candidates() -> u32 {
    3
}

fn default_min_mutation_kill_rate() -> f64 {
    0.80
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct VerificationSeparationPolicy {
    #[serde(default)]
    pub enforce_generator_verifier_separation: bool,
    #[serde(default)]
    pub enforce_lean_semantic_audit: bool,
    #[serde(default)]
    pub enforce_selective_parallel_search: bool,
    #[serde(default = "default_max_parallel_candidates")]
    pub max_parallel_candidates: u32,
    #[serde(default)]
    pub require_mutation_kill_floor: bool,
    #[serde(default = "default_min_mutation_kill_rate")]
    pub min_mutation_kill_rate: f64,
}

impl Default for VerificationSeparationPolicy {
    fn default() -> Self {
        Self {
            enforce_generator_verifier_separation: false,
            enforce_lean_semantic_audit: false,
            enforce_selective_parallel_search: false,
            max_parallel_candidates: default_max_parallel_candidates(),
            require_mutation_kill_floor: false,
            min_mutation_kill_rate: default_min_mutation_kill_rate(),
        }
    }
}

fn default_max_memory_file_bytes() -> usize { 2600 }
fn default_max_user_file_bytes() -> usize { 3200 }
fn default_max_soul_file_bytes() -> usize { 8192 }
fn default_max_skills_snapshot_bytes() -> usize { 120000 }
fn default_max_state_db_mb() -> u64 { 300 }
fn default_max_compression_threshold() -> f64 { 0.50 }
fn default_max_hygiene_hard_message_limit() -> u32 { 400 }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ContextHygienePolicy {
    #[serde(default)]
    pub enforce_context_hygiene: bool,
    #[serde(default = "default_max_memory_file_bytes")]
    pub max_memory_file_bytes: usize,
    #[serde(default = "default_max_user_file_bytes")]
    pub max_user_file_bytes: usize,
    #[serde(default = "default_max_soul_file_bytes")]
    pub max_soul_file_bytes: usize,
    #[serde(default = "default_max_skills_snapshot_bytes")]
    pub max_skills_snapshot_bytes: usize,
    #[serde(default = "default_max_state_db_mb")]
    pub max_state_db_mb: u64,
    #[serde(default = "default_max_compression_threshold")]
    pub max_compression_threshold: f64,
    #[serde(default = "default_max_hygiene_hard_message_limit")]
    pub max_hygiene_hard_message_limit: u32,
    #[serde(default)]
    pub require_auxiliary_model_separation: bool,
    #[serde(default)]
    pub require_context_poison_guard: bool,
}

impl Default for ContextHygienePolicy {
    fn default() -> Self {
        Self {
            enforce_context_hygiene: false,
            max_memory_file_bytes: default_max_memory_file_bytes(),
            max_user_file_bytes: default_max_user_file_bytes(),
            max_soul_file_bytes: default_max_soul_file_bytes(),
            max_skills_snapshot_bytes: default_max_skills_snapshot_bytes(),
            max_state_db_mb: default_max_state_db_mb(),
            max_compression_threshold: default_max_compression_threshold(),
            max_hygiene_hard_message_limit: default_max_hygiene_hard_message_limit(),
            require_auxiliary_model_separation: false,
            require_context_poison_guard: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RuntimePolicy {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub fallback_providers: FallbackPolicy,
    #[serde(default)]
    pub provider_invariants: ProviderInvariantsPolicy,
    #[serde(default)]
    pub compression_invariants: CompressionInvariantsPolicy,
    #[serde(default)]
    pub live_contract: LiveContractPolicy,
    #[serde(default)]
    pub drift_invariants: DriftInvariantsPolicy,
    #[serde(default)]
    pub skills_invariants: SkillsInvariantsPolicy,
    #[serde(default)]
    pub runtime_guards: RuntimeGuardsPolicy,
    #[serde(default)]
    pub ui_philosophy: UiPhilosophyPolicy,
    #[serde(default)]
    pub live_cadence: LiveCadencePolicy,
    #[serde(default)]
    pub skill_routing: SkillRoutingPolicy,
    #[serde(default)]
    pub loop_enforcement: LoopEnforcementPolicy,
    #[serde(default)]
    pub autonomy_guard: AutonomyGuardPolicy,
    #[serde(default)]
    pub verification_separation: VerificationSeparationPolicy,
    #[serde(default)]
    pub context_hygiene: ContextHygienePolicy,
}

impl Default for RuntimePolicy {
    fn default() -> Self {
        Self {
            version: default_version(),
            fallback_providers: FallbackPolicy::default(),
            provider_invariants: ProviderInvariantsPolicy::default(),
            compression_invariants: CompressionInvariantsPolicy::default(),
            live_contract: LiveContractPolicy::default(),
            drift_invariants: DriftInvariantsPolicy::default(),
            skills_invariants: SkillsInvariantsPolicy::default(),
            runtime_guards: RuntimeGuardsPolicy::default(),
            ui_philosophy: UiPhilosophyPolicy::default(),
            live_cadence: LiveCadencePolicy::default(),
            skill_routing: SkillRoutingPolicy::default(),
            loop_enforcement: LoopEnforcementPolicy::default(),
            autonomy_guard: AutonomyGuardPolicy::default(),
            verification_separation: VerificationSeparationPolicy::default(),
            context_hygiene: ContextHygienePolicy::default(),
        }
    }
}
