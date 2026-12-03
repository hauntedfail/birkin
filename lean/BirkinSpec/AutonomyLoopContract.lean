/-
  BirkinSpec.AutonomyLoopContract — Formally verified Phase 1 autonomy stop guard,
  policy bounds, ReTRAIL experience-preserving stagnation rewind, and local-only
  workspace completion invariants (ADR-030 Pillar 2).

  Proves:
  1. Static policy rejects `maxBounceCap = 0`, `maxBounceCap > 8`,
     `exactRepeatThreshold < 2`, `sameTargetFailThreshold < exactRepeatThreshold`,
     or missing `transform_tool_result` / `pre_verify` / `on_session_end` hooks.
  2. VoI premature-confirmation / idle-wait stop rejection always terminates within
     `min(maxBounceCap, 8)` attempts (and strictly `< 8`), never blocks when disabled,
     and strictly exempts the 4 Hard Stops and explicit `DECISION_NEEDED` escalations.
  3. ReTRAIL stagnation rewind triggers whenever exact-repeat or same-target failure
     thresholds are met and forbids bare resets lacking a non-empty failure summary
     or `DO NOT REPEAT` pivot directive.
  4. Local-only workspaces (`has_remote = false`) preserve receipt verification
     (`check`/`verify`/`prove`) without blocking completion for missing push/PR.
-/

namespace BirkinSpec

/-- Evaluated Hermes runtime configuration for ADR-030 Pillar 2 autonomy guards. -/
structure AutonomyPolicyInput where
  maxBounceCap             : Nat
  exactRepeatThreshold     : Nat
  sameTargetFailThreshold  : Nat
  requirePluginRewindHooks : Bool
  pluginTransformHook      : Bool
  pluginPreVerifyHook      : Bool
  pluginSessionEndHook     : Bool
  deriving DecidableEq, Repr

/-- Fail-closed static admission predicate for `autonomy_guard` policy. -/
def autonomyPolicyAdmitted (p : AutonomyPolicyInput) : Bool :=
  decide (1 ≤ p.maxBounceCap)
  && decide (p.maxBounceCap ≤ 8)
  && decide (2 ≤ p.exactRepeatThreshold)
  && decide (2 ≤ p.sameTargetFailThreshold)
  && decide (p.exactRepeatThreshold ≤ p.sameTargetFailThreshold)
  && (!p.requirePluginRewindHooks
      || (p.pluginTransformHook && p.pluginPreVerifyHook && p.pluginSessionEndHook))

/-- Effective bounce cap strictly bounded by 8 for guaranteed termination. -/
def effectiveBounceCap (maxBounceCap : Nat) : Nat :=
  Nat.min maxBounceCap 8

/-- VoI premature-confirmation & idle-wait stop rejection predicate. -/
def autonomyStopRejected
    (enforceAutonomyStop isHardStop hasDecisionNeeded hasPrematureOrIdleSignal : Bool)
    (attempt maxBounceCap : Nat) : Bool :=
  enforceAutonomyStop
  && (!isHardStop)
  && (!hasDecisionNeeded)
  && hasPrematureOrIdleSignal
  && decide (attempt < effectiveBounceCap maxBounceCap)

/-- Deterministic stagnation trigger predicate for `(tool, target, error_fingerprint)`. -/
def stagnationTriggered
    (exactRepeatCount exactRepeatThreshold sameTargetFailCount sameTargetFailThreshold : Nat) : Bool :=
  decide (exactRepeatThreshold ≤ exactRepeatCount)
  || decide (sameTargetFailThreshold ≤ sameTargetFailCount)

/-- ReTRAIL invariant: triggered rewinds require non-empty failure memory and pivot directive. -/
def rewindDirectiveAdmitted
    (triggered hasNonEmptyFailureSummary hasDoNotRepeatDirective : Bool) : Bool :=
  (!triggered) || (hasNonEmptyFailureSummary && hasDoNotRepeatDirective)

/-- Local-only workspace pre-complete admission (receipts preserved, no push/PR gate). -/
def localOnlyPreCompleteAdmitted (receiptsVerified requireClean cleanTree : Bool) : Bool :=
  receiptsVerified && (!requireClean || cleanTree)

theorem autonomyPolicyAdmitted_bounce_zero_false (p : AutonomyPolicyInput)
    (h : p.maxBounceCap = 0) :
    autonomyPolicyAdmitted p = false := by
  simp [autonomyPolicyAdmitted, h]

theorem autonomyPolicyAdmitted_bounce_gt_eight_false (p : AutonomyPolicyInput)
    (h : 8 < p.maxBounceCap) :
    autonomyPolicyAdmitted p = false := by
  have hnot : ¬ (p.maxBounceCap ≤ 8) := Nat.not_le.mpr h
  simp [autonomyPolicyAdmitted, hnot]

theorem autonomyPolicyAdmitted_exact_lt_two_false (p : AutonomyPolicyInput)
    (h : p.exactRepeatThreshold < 2) :
    autonomyPolicyAdmitted p = false := by
  have hnot : ¬ (2 ≤ p.exactRepeatThreshold) := Nat.not_le.mpr h
  simp [autonomyPolicyAdmitted, hnot]

theorem autonomyPolicyAdmitted_target_lt_exact_false (p : AutonomyPolicyInput)
    (h : p.sameTargetFailThreshold < p.exactRepeatThreshold) :
    autonomyPolicyAdmitted p = false := by
  have hnot : ¬ (p.exactRepeatThreshold ≤ p.sameTargetFailThreshold) := Nat.not_le.mpr h
  simp [autonomyPolicyAdmitted, hnot]

theorem autonomyPolicyAdmitted_sound (p : AutonomyPolicyInput)
    (h : autonomyPolicyAdmitted p = true) :
    1 ≤ p.maxBounceCap
    ∧ p.maxBounceCap ≤ 8
    ∧ 2 ≤ p.exactRepeatThreshold
    ∧ 2 ≤ p.sameTargetFailThreshold
    ∧ p.exactRepeatThreshold ≤ p.sameTargetFailThreshold
    ∧ (p.requirePluginRewindHooks = true →
        p.pluginTransformHook = true
        ∧ p.pluginPreVerifyHook = true
        ∧ p.pluginSessionEndHook = true) := by
  unfold autonomyPolicyAdmitted at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  rcases h with ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, hhooks⟩
  refine ⟨h1, h2, h3, h4, h5, ?_⟩
  intro hreq
  rw [hreq] at hhooks
  simp only [Bool.not_true, Bool.false_or, Bool.and_eq_true] at hhooks
  exact ⟨hhooks.1.1, hhooks.1.2, hhooks.2⟩

theorem autonomyPolicyAdmitted_hooks_opt_out (p : AutonomyPolicyInput)
    (h1 : 1 ≤ p.maxBounceCap)
    (h2 : p.maxBounceCap ≤ 8)
    (h3 : 2 ≤ p.exactRepeatThreshold)
    (h4 : 2 ≤ p.sameTargetFailThreshold)
    (h5 : p.exactRepeatThreshold ≤ p.sameTargetFailThreshold)
    (hopt : p.requirePluginRewindHooks = false) :
    autonomyPolicyAdmitted p = true := by
  simp [autonomyPolicyAdmitted, h1, h2, h3, h4, h5, hopt]

theorem autonomyStopRejected_disabled_false
    (isHardStop hasDecisionNeeded hasSignal : Bool)
    (attempt maxBounceCap : Nat) :
    autonomyStopRejected false isHardStop hasDecisionNeeded hasSignal attempt maxBounceCap = false := by
  simp [autonomyStopRejected]

theorem autonomyStopRejected_hard_stop_exempt
    (enforceAutonomyStop hasDecisionNeeded hasSignal : Bool)
    (attempt maxBounceCap : Nat) :
    autonomyStopRejected enforceAutonomyStop true hasDecisionNeeded hasSignal attempt maxBounceCap = false := by
  simp [autonomyStopRejected]

theorem autonomyStopRejected_decision_needed_exempt
    (enforceAutonomyStop isHardStop hasSignal : Bool)
    (attempt maxBounceCap : Nat) :
    autonomyStopRejected enforceAutonomyStop isHardStop true hasSignal attempt maxBounceCap = false := by
  simp [autonomyStopRejected]

theorem autonomyStopRejected_bounded_termination
    (enforceAutonomyStop isHardStop hasDecisionNeeded hasSignal : Bool)
    (attempt maxBounceCap : Nat)
    (hcap : effectiveBounceCap maxBounceCap ≤ attempt) :
    autonomyStopRejected enforceAutonomyStop isHardStop hasDecisionNeeded hasSignal attempt maxBounceCap = false := by
  have hnot : ¬ (attempt < effectiveBounceCap maxBounceCap) := Nat.not_lt.mpr hcap
  simp [autonomyStopRejected, hnot]

theorem autonomyStopRejected_hard_cap_eight
    (enforceAutonomyStop isHardStop hasDecisionNeeded hasSignal : Bool)
    (attempt maxBounceCap : Nat)
    (h8 : 8 ≤ attempt) :
    autonomyStopRejected enforceAutonomyStop isHardStop hasDecisionNeeded hasSignal attempt maxBounceCap = false := by
  have hcap : effectiveBounceCap maxBounceCap ≤ attempt :=
    Nat.le_trans (Nat.min_le_right maxBounceCap 8) h8
  exact autonomyStopRejected_bounded_termination
    enforceAutonomyStop isHardStop hasDecisionNeeded hasSignal attempt maxBounceCap hcap

theorem autonomyStopRejected_sound
    (enforceAutonomyStop isHardStop hasDecisionNeeded hasSignal : Bool)
    (attempt maxBounceCap : Nat)
    (h : autonomyStopRejected enforceAutonomyStop isHardStop hasDecisionNeeded hasSignal attempt maxBounceCap = true) :
    enforceAutonomyStop = true
    ∧ isHardStop = false
    ∧ hasDecisionNeeded = false
    ∧ hasSignal = true
    ∧ attempt < effectiveBounceCap maxBounceCap
    ∧ attempt < 8 := by
  unfold autonomyStopRejected at h
  simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at h
  rcases h with ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩
  have h8 : attempt < 8 := Nat.lt_of_lt_of_le h5 (Nat.min_le_right maxBounceCap 8)
  exact ⟨h1, h2, h3, h4, h5, h8⟩

theorem stagnationTriggered_below_thresholds_false
    (exactCount exactThresh targetCount targetThresh : Nat)
    (he : exactCount < exactThresh)
    (ht : targetCount < targetThresh) :
    stagnationTriggered exactCount exactThresh targetCount targetThresh = false := by
  have hne : ¬ (exactThresh ≤ exactCount) := Nat.not_le.mpr he
  have hnt : ¬ (targetThresh ≤ targetCount) := Nat.not_le.mpr ht
  simp [stagnationTriggered, hne, hnt]

theorem stagnationTriggered_exact_repeat_true
    (exactCount exactThresh targetCount targetThresh : Nat)
    (he : exactThresh ≤ exactCount) :
    stagnationTriggered exactCount exactThresh targetCount targetThresh = true := by
  simp [stagnationTriggered, he]

theorem stagnationTriggered_same_target_true
    (exactCount exactThresh targetCount targetThresh : Nat)
    (ht : targetThresh ≤ targetCount) :
    stagnationTriggered exactCount exactThresh targetCount targetThresh = true := by
  simp [stagnationTriggered, ht]

theorem rewindDirectiveAdmitted_bare_reset_false (hasDoNotRepeat : Bool) :
    rewindDirectiveAdmitted true false hasDoNotRepeat = false := by
  simp [rewindDirectiveAdmitted]

theorem rewindDirectiveAdmitted_missing_pivot_false (hasSummary : Bool) :
    rewindDirectiveAdmitted true hasSummary false = false := by
  simp [rewindDirectiveAdmitted]

theorem rewindDirectiveAdmitted_sound
    (hasSummary hasDoNotRepeat : Bool)
    (h : rewindDirectiveAdmitted true hasSummary hasDoNotRepeat = true) :
    hasSummary = true ∧ hasDoNotRepeat = true := by
  unfold rewindDirectiveAdmitted at h
  simp only [Bool.not_true, Bool.false_or, Bool.and_eq_true] at h
  exact h

theorem localOnlyPreCompleteAdmitted_missing_receipts_false (requireClean cleanTree : Bool) :
    localOnlyPreCompleteAdmitted false requireClean cleanTree = false := by
  simp [localOnlyPreCompleteAdmitted]

theorem localOnlyPreCompleteAdmitted_verified_ok (cleanTree : Bool) :
    localOnlyPreCompleteAdmitted true false cleanTree = true := by
  simp [localOnlyPreCompleteAdmitted]

end BirkinSpec
