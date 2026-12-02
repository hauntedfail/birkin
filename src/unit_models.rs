//! Pure data models, pass-condition parser, and disclosed proof-definition helpers
//! for zero-trust worker evidence verification (`birkin unit evaluate`).

use crate::workflow_models::PlanTaskSpec;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Default per-check execution timeout when a CheckDefinition omits `timeout_seconds`.
pub const DEFAULT_CHECK_TIMEOUT_SECS: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportedPassCondition {
    ExitCodeEq(i32),
}

impl SupportedPassCondition {
    pub fn evaluate(self, observed_exit_code: i32) -> bool {
        match self {
            Self::ExitCodeEq(expected) => observed_exit_code == expected,
        }
    }
}

/// Strictly parse executable pass conditions enforced by the evaluator.
/// Rejects arbitrary prose conditions that cannot be mechanically checked.
pub fn parse_pass_condition(raw: &str) -> Result<SupportedPassCondition, String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("exit_code") {
        let rest = rest.trim();
        if let Some(rhs) = rest.strip_prefix("==") {
            let code = rhs.trim().parse::<i32>().map_err(|_| {
                format!("Unsupported pass_condition '{trimmed}': expected integer after 'exit_code =='")
            })?;
            return Ok(SupportedPassCondition::ExitCodeEq(code));
        }
    }
    Err(format!(
        "Unsupported pass_condition '{trimmed}': evaluator enforces exact 'exit_code == <int>' only"
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkerClaimedCheck {
    pub id: String,
    pub exit_code: i32,
    #[serde(default)]
    pub output_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkerHandoffDocument {
    pub task_id: String,
    pub claimed_tree_digest: String,
    #[serde(default = "default_claimed_status")]
    pub claimed_status: String,
    #[serde(default)]
    pub claimed_checks: Vec<WorkerClaimedCheck>,
    #[serde(default)]
    pub claimed_changed_files: Vec<String>,
    #[serde(default)]
    pub failed_edits: usize,
    #[serde(default)]
    pub baseline_regressions: usize,
    #[serde(default)]
    pub infra_failure: bool,
    #[serde(default)]
    pub strategy_pivoted: bool,
    #[serde(default)]
    pub worker_identity: Option<String>,
    #[serde(default)]
    pub reviewer_identity: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

fn default_claimed_status() -> String {
    "pass".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CheckDefinition {
    pub id: String,
    pub kind: String,
    pub command: String,
    pub pass_condition: String,
    pub boundary: String,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
    #[serde(default)]
    pub receipt_command: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChecksManifest {
    pub checks: Vec<CheckDefinition>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplayedCheckResult {
    pub id: String,
    pub kind: String,
    pub command: String,
    pub pass_condition: String,
    pub boundary: String,
    pub observed_exit_code: i32,
    pub worker_claimed_exit_code: Option<i32>,
    pub passed: bool,
    pub claim_matched: bool,
    #[serde(default)]
    pub timed_out: bool,
    pub output_sha256: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttemptRecord {
    pub task_id: String,
    pub attempt: usize,
    pub tree_digest: Option<String>,
    #[serde(default)]
    pub check_set_sha256: Option<String>,
    #[serde(default)]
    pub authorized_check_set_sha256: Option<String>,
    pub observed_check_count: usize,
    pub failed_check_count: usize,
    pub failure_signature: Option<String>,
    pub next_action: String,
    pub admitted: bool,
    pub recorded_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelUnitConvergenceRequest {
    pub evidence_bound_to_tree: bool,
    pub definitions_disclosed: bool,
    pub checks_replayed_by_orchestrator: bool,
    pub worker_claims_match_observed: bool,
    pub scope_verified: bool,
    pub mutation_clean: bool,
    pub infra_failure: bool,
    pub observed_check_count: usize,
    pub failed_check_count: usize,
    pub attempt: usize,
    pub max_attempts: usize,
    pub has_prev_attempt: bool,
    pub prev_failed_check_count: usize,
    pub check_set_changed: bool,
    pub repeated_failure_signature: bool,
    pub strategy_pivoted: bool,
    pub independent_review_required: bool,
    pub independent_review_passed: bool,
}

pub fn derive_checks_from_task(task: &PlanTaskSpec) -> Vec<CheckDefinition> {
    task.verification
        .iter()
        .enumerate()
        .filter_map(|(idx, raw)| {
            let cmd = raw.method.trim();
            if cmd.is_empty() {
                None
            } else {
                Some(CheckDefinition {
                    id: format!("verify-{}", idx + 1),
                    kind: "measured_command".to_string(),
                    command: cmd.to_string(),
                    pass_condition: raw.expected.trim().to_string(),
                    boundary: format!(
                        "Measured shell command exit status on live working tree (default timeout={}s); proves pass_condition held on current snapshot, does not formally prove absence of untested edge cases.",
                        DEFAULT_CHECK_TIMEOUT_SECS
                    ),
                    timeout_seconds: None,
                    receipt_command: None,
                })
            }
        })
        .collect()
}

pub fn definitions_are_disclosed(defs: &[CheckDefinition]) -> bool {
    if defs.is_empty() {
        return false;
    }
    let mut seen_ids = std::collections::BTreeSet::new();
    defs.iter().all(|d| {
        let id = d.id.trim();
        !id.is_empty()
            && seen_ids.insert(id)
            && !d.kind.trim().is_empty()
            && !d.command.trim().is_empty()
            && !d.pass_condition.trim().is_empty()
            && parse_pass_condition(&d.pass_condition).is_ok()
            && !d.boundary.trim().is_empty()
            && d.timeout_seconds != Some(0)
    })
}

/// Resolve final admission and non-accepting action when Mode B Lean certification
/// runs after a kernel verdict (so failed certificates never publish `next_action = accept`).
pub fn resolve_certified_verdict(
    kernel_admitted: bool,
    kernel_next_action: &str,
    attempt: usize,
    max_attempts: usize,
    certified: Option<bool>,
    cert_detail: Option<&str>,
) -> (bool, String, Option<String>) {
    let cert_failed = certified == Some(false);
    let admitted = kernel_admitted && !cert_failed;
    let final_next_action = if admitted {
        "accept".to_string()
    } else if cert_failed && kernel_next_action == "accept" {
        if attempt >= max_attempts {
            "stop_escalate".to_string()
        } else {
            "pivot_diagnose".to_string()
        }
    } else {
        kernel_next_action.to_string()
    };
    let cert_reason = if cert_failed {
        let detail = cert_detail.unwrap_or("Lean 4 certificate check returned certified=false");
        Some(format!(
            "[UNIT_CERTIFICATION_FAILED] Lean 4 Mode B certificate verification failed: {detail}"
        ))
    } else {
        None
    };
    (admitted, final_next_action, cert_reason)
}

pub fn build_proof_definition(defs: &[CheckDefinition]) -> Value {
    json!({
        "kernel_module": "BirkinSpec.UnitConvergence",
        "predicates": ["unitAccepted", "unitStalled", "unitNextAction", "evalUnitConvergence"],
        "disclosed_theorems": [
            "unitAccepted_unbound_tree_false",
            "unitAccepted_undisclosed_def_false",
            "unitAccepted_unreplayed_false",
            "unitAccepted_claim_mismatch_false",
            "unitAccepted_scope_violation_false",
            "unitAccepted_dirty_mutation_false",
            "unitAccepted_infra_failure_false",
            "unitAccepted_check_set_changed_false",
            "unitAccepted_zero_checks_false",
            "unitAccepted_failed_checks_false",
            "unitAccepted_budget_exceeded_false",
            "unitAccepted_missing_review_false",
            "unitNextAction_accept_iff",
            "unitNextAction_budget_exhausted_stops",
            "unitNextAction_repeated_sig_no_blind_retry",
            "unitNextAction_stall_no_blind_retry",
            "unitNextAction_check_set_changed_no_blind_retry",
            "unitNextAction_claim_mismatch_no_blind_retry"
        ],
        "default_check_timeout_seconds": DEFAULT_CHECK_TIMEOUT_SECS,
        "enforced_pass_condition_grammar": "exit_code == <int>",
        "checks_definition": defs,
        "formal_vs_measured_boundary": {
            "formally_proved_in_lean4": "Zero-trust admission soundness, termination at max_attempts, prohibition of blind retry on repeated failure signatures, stalls, unauthorized check-set changes, or worker claim mismatches, and equivalence of accept action with unitAccepted.",
            "empirically_measured_by_birkin": "Live Git tree digest (pre- and post-replay), full working-tree changed-file scope containment, declared checkout_root verification, timeout-bounded replayed check exit codes and output SHA-256 digests, and hash-chained receipt ledger verification.",
            "not_proved": "Absence of semantic defects outside the declared verification commands and independent review scope."
        }
    })
}
