/-
  BirkinSpec.VerificationSeparationContract — Formally verified ADR-030 Pillar 3
  invariants (Phase 2 & Phase 4):

  1. Generator-Verifier Role Separation (ImpossibleBench / RE-Bench anti-gaming):
     When separation is enforced, an `implementer` role is unconditionally blocked
     from modifying verification surfaces (tests, Lean specs, `.birkin/config.yaml`),
     and a `verifier` role is blocked from mutating production implementation files.
  2. Lean 4 Semantic Integrity Audit (SemantEq / ShadowBench):
     When semantic auditing is enabled, tautology specs (`P ↔ True`, `: True`),
     trivial proof bypasses (`by trivial`, `True.intro`), or missing shadow
     negative/boundary theorems cause fail-closed rejection.
  3. Selective Test-Time Parallel Search (Snell / S* / CodeMonkeys):
     Normal first-pass tasks stay zero-overhead single-path; parallel candidate
     generation activates ONLY after prior failures or on high-risk changes, with
     candidate budget strictly bounded to `2..=4`.
  4. Static Policy Bounds:
     Candidate budget must lie in `2..=4` and mutation kill-rate floor in `50..=100`
     percent when enabled.
-/

namespace BirkinSpec

/-- Agent execution role for generator-verifier privilege separation. -/
inductive SeparationRole where
  | neutral
  | implementer
  | verifier
  deriving DecidableEq, Repr

/-- Evaluated policy configuration for ADR-030 Pillar 3 verification separation. -/
structure VerificationSeparationPolicyInput where
  enforceSelectiveSearch : Bool
  maxParallelCandidates  : Nat
  requireMutationFloor   : Bool
  minMutationKillPct     : Nat
  deriving DecidableEq, Repr

/-- Fail-closed static policy admissibility predicate. -/
def separationPolicyAdmitted (p : VerificationSeparationPolicyInput) : Bool :=
  (!p.enforceSelectiveSearch
   || (decide (2 ≤ p.maxParallelCandidates) && decide (p.maxParallelCandidates ≤ 4)))
  && (!p.requireMutationFloor
      || (decide (50 ≤ p.minMutationKillPct) && decide (p.minMutationKillPct ≤ 100)))

/-- Generator-verifier file-write admission predicate. -/
def separationWriteAdmitted
    (enforceSeparation : Bool)
    (role : SeparationRole)
    (isVerificationSurface : Bool) : Bool :=
  if !enforceSeparation then
    true
  else
    match role with
    | .neutral     => true
    | .implementer => !isVerificationSurface
    | .verifier    => isVerificationSurface

/-- Lean 4 SemantEq / ShadowBench semantic audit admission predicate. -/
def leanSemanticAuditAdmitted
    (enforceSemanticAudit hasTautologySpec hasTrivialBypass missingShadowPair : Bool) : Bool :=
  (!enforceSemanticAudit)
  || ((!hasTautologySpec) && (!hasTrivialBypass) && (!missingShadowPair))

/-- Selective test-time parallel search activation predicate (zero overhead on routine pass-1). -/
def selectiveParallelSearchActivated
    (enforceSelectiveSearch isHighRisk : Bool)
    (priorFailures maxCandidates : Nat) : Bool :=
  enforceSelectiveSearch
  && decide (2 ≤ maxCandidates)
  && decide (maxCandidates ≤ 4)
  && (isHighRisk || decide (1 ≤ priorFailures))

theorem separationPolicyAdmitted_candidates_lt_two_false (p : VerificationSeparationPolicyInput)
    (henf : p.enforceSelectiveSearch = true)
    (h : p.maxParallelCandidates < 2) :
    separationPolicyAdmitted p = false := by
  have hnot : ¬ (2 ≤ p.maxParallelCandidates) := Nat.not_le.mpr h
  simp [separationPolicyAdmitted, henf, hnot]

theorem separationPolicyAdmitted_candidates_gt_four_false (p : VerificationSeparationPolicyInput)
    (henf : p.enforceSelectiveSearch = true)
    (h : 4 < p.maxParallelCandidates) :
    separationPolicyAdmitted p = false := by
  have hnot : ¬ (p.maxParallelCandidates ≤ 4) := Nat.not_le.mpr h
  simp [separationPolicyAdmitted, henf, hnot]

theorem separationPolicyAdmitted_mutation_lt_fifty_false (p : VerificationSeparationPolicyInput)
    (hmut : p.requireMutationFloor = true)
    (h : p.minMutationKillPct < 50) :
    separationPolicyAdmitted p = false := by
  have hnot : ¬ (50 ≤ p.minMutationKillPct) := Nat.not_le.mpr h
  simp [separationPolicyAdmitted, hmut, hnot]

theorem separationPolicyAdmitted_mutation_gt_hundred_false (p : VerificationSeparationPolicyInput)
    (hmut : p.requireMutationFloor = true)
    (h : 100 < p.minMutationKillPct) :
    separationPolicyAdmitted p = false := by
  have hnot : ¬ (p.minMutationKillPct ≤ 100) := Nat.not_le.mpr h
  simp [separationPolicyAdmitted, hmut, hnot]

theorem separationPolicyAdmitted_sound (p : VerificationSeparationPolicyInput)
    (h : separationPolicyAdmitted p = true) :
    (p.enforceSelectiveSearch = true → 2 ≤ p.maxParallelCandidates ∧ p.maxParallelCandidates ≤ 4)
    ∧ (p.requireMutationFloor = true → 50 ≤ p.minMutationKillPct ∧ p.minMutationKillPct ≤ 100) := by
  unfold separationPolicyAdmitted at h
  simp only [Bool.and_eq_true] at h
  rcases h with ⟨hsearch, hmut⟩
  constructor
  · intro hs
    rw [hs] at hsearch
    simp only [Bool.not_true, Bool.false_or, Bool.and_eq_true, decide_eq_true_eq] at hsearch
    exact hsearch
  · intro hm
    rw [hm] at hmut
    simp only [Bool.not_true, Bool.false_or, Bool.and_eq_true, decide_eq_true_eq] at hmut
    exact hmut

theorem separationWriteAdmitted_implementer_blocked_on_verification :
    separationWriteAdmitted true .implementer true = false := by
  rfl

theorem separationWriteAdmitted_verifier_blocked_on_production :
    separationWriteAdmitted true .verifier false = false := by
  rfl

theorem separationWriteAdmitted_implementer_allowed_on_production :
    separationWriteAdmitted true .implementer false = true := by
  rfl

theorem separationWriteAdmitted_verifier_allowed_on_verification :
    separationWriteAdmitted true .verifier true = true := by
  rfl

theorem leanSemanticAuditAdmitted_tautology_false (hasTrivial missingShadow : Bool) :
    leanSemanticAuditAdmitted true true hasTrivial missingShadow = false := by
  simp [leanSemanticAuditAdmitted]

theorem leanSemanticAuditAdmitted_trivial_bypass_false (hasTaut missingShadow : Bool) :
    leanSemanticAuditAdmitted true hasTaut true missingShadow = false := by
  simp [leanSemanticAuditAdmitted]

theorem leanSemanticAuditAdmitted_missing_shadow_false (hasTaut hasTrivial : Bool) :
    leanSemanticAuditAdmitted true hasTaut hasTrivial true = false := by
  simp [leanSemanticAuditAdmitted]

theorem leanSemanticAuditAdmitted_sound
    (hasTaut hasTrivial missingShadow : Bool)
    (h : leanSemanticAuditAdmitted true hasTaut hasTrivial missingShadow = true) :
    hasTaut = false ∧ hasTrivial = false ∧ missingShadow = false := by
  unfold leanSemanticAuditAdmitted at h
  simp only [Bool.not_true, Bool.false_or, Bool.and_eq_true, Bool.not_eq_true'] at h
  exact ⟨h.1.1, h.1.2, h.2⟩

theorem selectiveParallelSearchActivated_routine_first_pass_false
    (enforce : Bool) (maxCandidates : Nat) :
    selectiveParallelSearchActivated enforce false 0 maxCandidates = false := by
  simp [selectiveParallelSearchActivated]

theorem selectiveParallelSearchActivated_sound
    (enforce isHighRisk : Bool) (priorFailures maxCandidates : Nat)
    (h : selectiveParallelSearchActivated enforce isHighRisk priorFailures maxCandidates = true) :
    enforce = true
    ∧ 2 ≤ maxCandidates
    ∧ maxCandidates ≤ 4
    ∧ (isHighRisk = true ∨ 1 ≤ priorFailures) := by
  unfold selectiveParallelSearchActivated at h
  simp only [Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at h
  exact ⟨h.1.1.1, h.1.1.2, h.1.2, h.2⟩

end BirkinSpec
