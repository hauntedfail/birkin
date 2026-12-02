/-
  BirkinSpec.UnitConvergence — Formally verified zero-trust worker evaluation
  and anti-negative-loop convergence gate (`birkin unit evaluate`).

  Proves fail-closed properties for orchestrator evaluation of bounded worker units:
  1. Orchestrators never accept worker self-reports without independent verification
     (`checksReplayedByOrchestrator = true`), live tree binding (`evidenceBoundToTree = true`),
     disclosed check definitions/boundaries (`definitionsDisclosed = true`), and exact
     agreement between worker claims and independently observed outcomes
     (`workerClaimsMatchObserved = true`).
  2. Scope violations, failed file mutations, zero observed checks, failing checks,
     infra failures, or missing required independent reviews always fail closed.
  3. Termination / anti-infinite-loop guarantee: once `attempt >= maxAttempts` (or budget
     is zero), any non-accepted unit deterministically routes to `.stopEscalate`.
  4. Anti-negative-loop guarantees: repeated failure signatures, non-decreasing failure
     counts (stalls), and worker claim mismatches can never route to blind `.retryTargeted`
     (they force `.pivotDiagnose` once, then `.stopEscalate`).
  5. Exact classifier soundness: `unitNextAction ev = .accept ↔ unitAccepted ev = true`.
-/

namespace BirkinSpec

inductive UnitNextAction where
  | accept
  | retryTargeted
  | pivotDiagnose
  | backoffInfra
  | stopEscalate
  deriving DecidableEq, Repr

def unitNextActionWire : UnitNextAction → String
  | .accept        => "accept"
  | .retryTargeted => "retry_targeted"
  | .pivotDiagnose => "pivot_diagnose"
  | .backoffInfra  => "backoff_infra"
  | .stopEscalate  => "stop_escalate"

structure UnitEvalEvidence where
  evidenceBoundToTree          : Bool
  definitionsDisclosed         : Bool
  checksReplayedByOrchestrator : Bool
  workerClaimsMatchObserved    : Bool
  scopeVerified                : Bool
  mutationClean                : Bool
  infraFailure                 : Bool
  observedCheckCount           : Nat
  failedCheckCount             : Nat
  attempt                      : Nat
  maxAttempts                  : Nat
  hasPrevAttempt               : Bool
  prevFailedCheckCount         : Nat
  checkSetChanged              : Bool
  repeatedFailureSignature     : Bool
  strategyPivoted              : Bool
  independentReviewRequired    : Bool
  independentReviewPassed      : Bool
  deriving DecidableEq, Repr

def unitAccepted (ev : UnitEvalEvidence) : Bool :=
  ev.evidenceBoundToTree
  && ev.definitionsDisclosed
  && ev.checksReplayedByOrchestrator
  && ev.workerClaimsMatchObserved
  && ev.scopeVerified
  && ev.mutationClean
  && !ev.infraFailure
  && !ev.checkSetChanged
  && decide (0 < ev.observedCheckCount)
  && (ev.failedCheckCount == 0)
  && decide (0 < ev.attempt)
  && decide (ev.attempt ≤ ev.maxAttempts)
  && (!ev.independentReviewRequired || ev.independentReviewPassed)

def unitStalled (ev : UnitEvalEvidence) : Bool :=
  ev.hasPrevAttempt && !ev.checkSetChanged && decide (ev.prevFailedCheckCount ≤ ev.failedCheckCount)

def unitNextAction (ev : UnitEvalEvidence) : UnitNextAction :=
  if unitAccepted ev then
    .accept
  else if ev.attempt == 0 || ev.maxAttempts == 0 || decide (ev.maxAttempts ≤ ev.attempt) then
    .stopEscalate
  else if ev.infraFailure then
    .backoffInfra
  else if !ev.evidenceBoundToTree || !ev.definitionsDisclosed || !ev.checksReplayedByOrchestrator then
    if ev.strategyPivoted then .stopEscalate else .pivotDiagnose
  else if !ev.workerClaimsMatchObserved || !ev.scopeVerified || !ev.mutationClean || ev.checkSetChanged then
    if ev.strategyPivoted then .stopEscalate else .pivotDiagnose
  else if ev.repeatedFailureSignature || unitStalled ev then
    if ev.strategyPivoted then .stopEscalate else .pivotDiagnose
  else
    .retryTargeted

theorem unitAccepted_unbound_tree_false (ev : UnitEvalEvidence)
    (h : ev.evidenceBoundToTree = false) :
    unitAccepted ev = false := by
  simp [unitAccepted, h]

theorem unitAccepted_undisclosed_def_false (ev : UnitEvalEvidence)
    (h : ev.definitionsDisclosed = false) :
    unitAccepted ev = false := by
  simp [unitAccepted, h]

theorem unitAccepted_unreplayed_false (ev : UnitEvalEvidence)
    (h : ev.checksReplayedByOrchestrator = false) :
    unitAccepted ev = false := by
  simp [unitAccepted, h]

theorem unitAccepted_claim_mismatch_false (ev : UnitEvalEvidence)
    (h : ev.workerClaimsMatchObserved = false) :
    unitAccepted ev = false := by
  simp [unitAccepted, h]

theorem unitAccepted_scope_violation_false (ev : UnitEvalEvidence)
    (h : ev.scopeVerified = false) :
    unitAccepted ev = false := by
  simp [unitAccepted, h]

theorem unitAccepted_dirty_mutation_false (ev : UnitEvalEvidence)
    (h : ev.mutationClean = false) :
    unitAccepted ev = false := by
  simp [unitAccepted, h]

theorem unitAccepted_infra_failure_false (ev : UnitEvalEvidence)
    (h : ev.infraFailure = true) :
    unitAccepted ev = false := by
  simp [unitAccepted, h]

theorem unitAccepted_zero_checks_false (ev : UnitEvalEvidence)
    (h : ev.observedCheckCount = 0) :
    unitAccepted ev = false := by
  simp [unitAccepted, h]

theorem unitAccepted_failed_checks_false (ev : UnitEvalEvidence)
    (h : 0 < ev.failedCheckCount) :
    unitAccepted ev = false := by
  have hne : (ev.failedCheckCount == 0) = false := by
    cases hf : ev.failedCheckCount with
    | zero => omega
    | succ _ => rfl
  simp [unitAccepted, hne]

theorem unitAccepted_budget_exceeded_false (ev : UnitEvalEvidence)
    (h : ev.maxAttempts < ev.attempt) :
    unitAccepted ev = false := by
  have hnot : ¬(ev.attempt ≤ ev.maxAttempts) := Nat.not_le_of_gt h
  have hd : decide (ev.attempt ≤ ev.maxAttempts) = false := decide_eq_false hnot
  simp [unitAccepted, hd]

theorem unitAccepted_missing_review_false (ev : UnitEvalEvidence)
    (hreq : ev.independentReviewRequired = true)
    (hpass : ev.independentReviewPassed = false) :
    unitAccepted ev = false := by
  simp [unitAccepted, hreq, hpass]

theorem unitNextAction_accept_iff (ev : UnitEvalEvidence) :
    unitNextAction ev = .accept ↔ unitAccepted ev = true := by
  unfold unitNextAction
  cases ha : unitAccepted ev
  · constructor
    · intro h
      split at h
      · contradiction
      · split at h
        · contradiction
        · split at h
          · contradiction
          · split at h
            · split at h <;> contradiction
            · split at h
              · split at h <;> contradiction
              · split at h
                · split at h <;> contradiction
                · contradiction
    · intro h; contradiction
  · simp

theorem unitNextAction_budget_exhausted_stops (ev : UnitEvalEvidence)
    (hacc : unitAccepted ev = false)
    (hbud : ev.maxAttempts ≤ ev.attempt) :
    unitNextAction ev = .stopEscalate := by
  have hd : decide (ev.maxAttempts ≤ ev.attempt) = true := decide_eq_true hbud
  simp [unitNextAction, hacc, hd]

theorem unitNextAction_repeated_sig_no_blind_retry (ev : UnitEvalEvidence)
    (hacc : unitAccepted ev = false)
    (hinf : ev.infraFailure = false)
    (hrep : ev.repeatedFailureSignature = true) :
    unitNextAction ev ≠ .retryTargeted := by
  unfold unitNextAction
  simp only [hacc, hinf, hrep, Bool.false_eq_true, ↓reduceIte, Bool.true_or]
  split
  · decide
  · split
    · split <;> decide
    · split
      · split <;> decide
      · split <;> decide

theorem unitNextAction_stall_no_blind_retry (ev : UnitEvalEvidence)
    (hacc : unitAccepted ev = false)
    (hinf : ev.infraFailure = false)
    (hprev : ev.hasPrevAttempt = true)
    (hst : ev.prevFailedCheckCount ≤ ev.failedCheckCount) :
    unitNextAction ev ≠ .retryTargeted := by
  cases hcs : ev.checkSetChanged
  · have hstBool : unitStalled ev = true := by
      simp [unitStalled, hprev, hcs, hst]
    unfold unitNextAction
    simp only [hacc, hinf, hstBool, Bool.false_eq_true, ↓reduceIte, Bool.or_true]
    split
    · decide
    · split
      · split <;> decide
      · split
        · split <;> decide
        · split <;> decide
  · unfold unitNextAction
    simp only [hacc, hinf, hcs, Bool.false_eq_true, ↓reduceIte, Bool.or_true]
    split
    · decide
    · split
      · split <;> decide
      · split <;> decide

theorem unitAccepted_check_set_changed_false (ev : UnitEvalEvidence)
    (h : ev.checkSetChanged = true) :
    unitAccepted ev = false := by
  simp [unitAccepted, h]

theorem unitNextAction_check_set_changed_no_blind_retry (ev : UnitEvalEvidence)
    (hacc : unitAccepted ev = false)
    (hinf : ev.infraFailure = false)
    (hcs : ev.checkSetChanged = true) :
    unitNextAction ev ≠ .retryTargeted := by
  unfold unitNextAction
  simp only [hacc, hinf, hcs, Bool.false_eq_true, ↓reduceIte, Bool.or_true]
  split
  · decide
  · split
    · split <;> decide
    · split <;> decide

theorem unitNextAction_claim_mismatch_no_blind_retry (ev : UnitEvalEvidence)
    (hacc : unitAccepted ev = false)
    (hinf : ev.infraFailure = false)
    (hmis : ev.workerClaimsMatchObserved = false) :
    unitNextAction ev ≠ .retryTargeted := by
  unfold unitNextAction
  simp only [hacc, hinf, hmis, Bool.false_eq_true, Bool.not_false, ↓reduceIte, Bool.true_or]
  split
  · decide
  · split
    · split <;> decide
    · split <;> decide

end BirkinSpec
