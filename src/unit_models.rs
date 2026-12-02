//! Pure data models and disclosed proof-definition helpers for zero-trust
//! worker evidence verification (`birkin unit evaluate`).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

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
    pub output_sha256: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttemptRecord {
    pub task_id: String,
    pub attempt: usize,
    pub tree_digest: Option<String>,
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
    pub repeated_failure_signature: bool,
    pub strategy_pivoted: bool,
    pub independent_review_required: bool,
    pub independent_review_passed: bool,
}

pub fn definitions_are_disclosed(defs: &[CheckDefinition]) -> bool {
    !defs.is_empty()
        && defs.iter().all(|d| {
            !d.id.trim().is_empty()
                && !d.kind.trim().is_empty()
                && !d.command.trim().is_empty()
                && !d.pass_condition.trim().is_empty()
                && !d.boundary.trim().is_empty()
        })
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
            "unitAccepted_zero_checks_false",
            "unitAccepted_failed_checks_false",
            "unitAccepted_budget_exceeded_false",
            "unitAccepted_missing_review_false",
            "unitNextAction_accept_iff",
            "unitNextAction_budget_exhausted_stops",
            "unitNextAction_repeated_sig_no_blind_retry",
            "unitNextAction_stall_no_blind_retry",
            "unitNextAction_claim_mismatch_no_blind_retry"
        ],
        "checks_definition": defs,
        "formal_vs_measured_boundary": {
            "formally_proved_in_lean4": "Zero-trust admission soundness, termination at max_attempts, prohibition of blind retry on repeated failure signatures, stalls, or worker claim mismatches, and equivalence of accept action with unitAccepted.",
            "empirically_measured_by_birkin": "Live Git tree digest, changed-file scope containment, replayed check command exit codes and output SHA-256 digests, and hash-chained receipt ledger verification.",
            "not_proved": "Absence of semantic defects outside the declared verification commands and independent review scope."
        }
    })
}
