/-
  BirkinSpec.ContextHygieneContract — Formally verified context hygiene,
  compression-drain bounds, auxiliary model separation, and persistent-context
  poisoning guard invariants.

  1. Static Policy Admissibility (`contextHygienePolicyAdmitted`):
     When `enforceContextHygiene = true`, all seven context-budget bounds must lie
     within their admissible safety intervals:
     - `maxMemoryFileBytes`         in `512..=8192`
     - `maxUserFileBytes`           in `512..=8192`
     - `maxSoulFileBytes`           in `512..=32768`
     - `maxSkillsSnapshotBytes`     in `4096..=262144`
     - `maxStateDbMb`               in `16..=2048`
     - `maxCompressionThresholdPct` in `15..=90` (representing `0.15..=0.90`)
     - `maxHygieneHardMsgLimit`     in `50..=2000`
  2. Persistent-Context Write Poisoning Guard (`contextWritePoisonBlocked`):
     Any persistent-context write carrying prompt-injection triggers, raw secrets,
     or forged peer-approval claims is unconditionally blocked; non-persistent or
     clean writes are never blocked.
  3. Runtime Configuration Admissibility (`contextRuntimeConfigAdmitted`):
     When enforced, `compression.threshold` and `compression.hygiene_hard_message_limit`
     must stay positive and within configured bounds, auxiliary separation must hold
     when required, and the in-process poison guard must be installed when required.
-/

namespace BirkinSpec

/-- Evaluated static policy configuration for `context_hygiene`. -/
structure ContextHygienePolicyInput where
  enforceContextHygiene      : Bool
  maxMemoryFileBytes         : Nat
  maxUserFileBytes           : Nat
  maxSoulFileBytes           : Nat
  maxSkillsSnapshotBytes     : Nat
  maxStateDbMb               : Nat
  maxCompressionThresholdPct : Nat
  maxHygieneHardMsgLimit     : Nat
  deriving DecidableEq, Repr

/-- Fail-closed static policy admissibility predicate for `context_hygiene`. -/
def contextHygienePolicyAdmitted (p : ContextHygienePolicyInput) : Bool :=
  (!p.enforceContextHygiene)
  || (decide (512 ≤ p.maxMemoryFileBytes) && decide (p.maxMemoryFileBytes ≤ 8192)
      && decide (512 ≤ p.maxUserFileBytes) && decide (p.maxUserFileBytes ≤ 8192)
      && decide (512 ≤ p.maxSoulFileBytes) && decide (p.maxSoulFileBytes ≤ 32768)
      && decide (4096 ≤ p.maxSkillsSnapshotBytes) && decide (p.maxSkillsSnapshotBytes ≤ 262144)
      && decide (16 ≤ p.maxStateDbMb) && decide (p.maxStateDbMb ≤ 2048)
      && decide (15 ≤ p.maxCompressionThresholdPct) && decide (p.maxCompressionThresholdPct ≤ 90)
      && decide (50 ≤ p.maxHygieneHardMsgLimit) && decide (p.maxHygieneHardMsgLimit ≤ 2000))

/-- Fail-closed persistent-context write poisoning guard predicate. -/
def contextWritePoisonBlocked
    (isPersistentWrite hasPromptInjection hasRawSecret hasForgedApproval : Bool) : Bool :=
  isPersistentWrite && (hasPromptInjection || hasRawSecret || hasForgedApproval)

/-- Runtime Hermes host configuration admissibility predicate under `context_hygiene`. -/
def contextRuntimeConfigAdmitted
    (enforce : Bool)
    (cfgThresholdPct maxThresholdPct cfgMsgLimit maxMsgLimit : Nat)
    (requireAuxSep auxSeparated requirePoisonGuard poisonGuardInstalled : Bool) : Bool :=
  (!enforce)
  || (decide (1 ≤ cfgThresholdPct)
      && decide (cfgThresholdPct ≤ maxThresholdPct)
      && decide (1 ≤ cfgMsgLimit)
      && decide (cfgMsgLimit ≤ maxMsgLimit)
      && ((!requireAuxSep) || auxSeparated)
      && ((!requirePoisonGuard) || poisonGuardInstalled))

theorem contextHygienePolicyAdmitted_disabled_true (p : ContextHygienePolicyInput)
    (hdis : p.enforceContextHygiene = false) :
    contextHygienePolicyAdmitted p = true := by
  simp [contextHygienePolicyAdmitted, hdis]

theorem contextHygienePolicyAdmitted_memory_too_small_false (p : ContextHygienePolicyInput)
    (henf : p.enforceContextHygiene = true)
    (h : p.maxMemoryFileBytes < 512) :
    contextHygienePolicyAdmitted p = false := by
  have hnot : ¬ (512 ≤ p.maxMemoryFileBytes) := Nat.not_le.mpr h
  simp [contextHygienePolicyAdmitted, henf, hnot]

theorem contextHygienePolicyAdmitted_memory_too_large_false (p : ContextHygienePolicyInput)
    (henf : p.enforceContextHygiene = true)
    (h : 8192 < p.maxMemoryFileBytes) :
    contextHygienePolicyAdmitted p = false := by
  have hnot : ¬ (p.maxMemoryFileBytes ≤ 8192) := Nat.not_le.mpr h
  simp [contextHygienePolicyAdmitted, henf, hnot]

theorem contextHygienePolicyAdmitted_compression_threshold_too_high_false
    (p : ContextHygienePolicyInput)
    (henf : p.enforceContextHygiene = true)
    (h : 90 < p.maxCompressionThresholdPct) :
    contextHygienePolicyAdmitted p = false := by
  have hnot : ¬ (p.maxCompressionThresholdPct ≤ 90) := Nat.not_le.mpr h
  simp [contextHygienePolicyAdmitted, henf, hnot]

theorem contextHygienePolicyAdmitted_msg_limit_too_low_false (p : ContextHygienePolicyInput)
    (henf : p.enforceContextHygiene = true)
    (h : p.maxHygieneHardMsgLimit < 50) :
    contextHygienePolicyAdmitted p = false := by
  have hnot : ¬ (50 ≤ p.maxHygieneHardMsgLimit) := Nat.not_le.mpr h
  simp [contextHygienePolicyAdmitted, henf, hnot]

theorem contextHygienePolicyAdmitted_msg_limit_too_high_false (p : ContextHygienePolicyInput)
    (henf : p.enforceContextHygiene = true)
    (h : 2000 < p.maxHygieneHardMsgLimit) :
    contextHygienePolicyAdmitted p = false := by
  have hnot : ¬ (p.maxHygieneHardMsgLimit ≤ 2000) := Nat.not_le.mpr h
  simp [contextHygienePolicyAdmitted, henf, hnot]

theorem contextHygienePolicyAdmitted_sound (p : ContextHygienePolicyInput)
    (henf : p.enforceContextHygiene = true)
    (h : contextHygienePolicyAdmitted p = true) :
    (512 ≤ p.maxMemoryFileBytes ∧ p.maxMemoryFileBytes ≤ 8192)
    ∧ (512 ≤ p.maxUserFileBytes ∧ p.maxUserFileBytes ≤ 8192)
    ∧ (512 ≤ p.maxSoulFileBytes ∧ p.maxSoulFileBytes ≤ 32768)
    ∧ (4096 ≤ p.maxSkillsSnapshotBytes ∧ p.maxSkillsSnapshotBytes ≤ 262144)
    ∧ (16 ≤ p.maxStateDbMb ∧ p.maxStateDbMb ≤ 2048)
    ∧ (15 ≤ p.maxCompressionThresholdPct ∧ p.maxCompressionThresholdPct ≤ 90)
    ∧ (50 ≤ p.maxHygieneHardMsgLimit ∧ p.maxHygieneHardMsgLimit ≤ 2000) := by
  unfold contextHygienePolicyAdmitted at h
  rw [henf] at h
  simp only [Bool.not_true, Bool.false_or, Bool.and_eq_true, decide_eq_true_eq] at h
  rcases h with ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hm1, hm2⟩, hu1⟩, hu2⟩, hs1⟩, hs2⟩, hk1⟩, hk2⟩, hd1⟩, hd2⟩, hc1⟩, hc2⟩, hl1⟩, hl2⟩
  exact ⟨⟨hm1, hm2⟩, ⟨hu1, hu2⟩, ⟨hs1, hs2⟩, ⟨hk1, hk2⟩, ⟨hd1, hd2⟩, ⟨hc1, hc2⟩, ⟨hl1, hl2⟩⟩

theorem contextWritePoisonBlocked_non_persistent_false
    (hasInj hasSec hasForged : Bool) :
    contextWritePoisonBlocked false hasInj hasSec hasForged = false := by
  simp [contextWritePoisonBlocked]

theorem contextWritePoisonBlocked_clean_false (isPersistent : Bool) :
    contextWritePoisonBlocked isPersistent false false false = false := by
  simp [contextWritePoisonBlocked]

theorem contextWritePoisonBlocked_prompt_injection_true (hasSec hasForged : Bool) :
    contextWritePoisonBlocked true true hasSec hasForged = true := by
  simp [contextWritePoisonBlocked]

theorem contextWritePoisonBlocked_raw_secret_true (hasInj hasForged : Bool) :
    contextWritePoisonBlocked true hasInj true hasForged = true := by
  simp [contextWritePoisonBlocked]

theorem contextWritePoisonBlocked_forged_approval_true (hasInj hasSec : Bool) :
    contextWritePoisonBlocked true hasInj hasSec true = true := by
  simp [contextWritePoisonBlocked]

theorem contextWritePoisonBlocked_iff
    (isPersistent hasInj hasSec hasForged : Bool) :
    contextWritePoisonBlocked isPersistent hasInj hasSec hasForged = true ↔
      (isPersistent = true ∧ (hasInj = true ∨ hasSec = true ∨ hasForged = true)) := by
  cases isPersistent <;> cases hasInj <;> cases hasSec <;> cases hasForged <;>
    simp [contextWritePoisonBlocked]

theorem contextRuntimeConfigAdmitted_threshold_exceeded_false
    (cfgTh maxTh cfgLim maxLim : Nat) (reqAux auxSep reqGuard guardInst : Bool)
    (h : maxTh < cfgTh) :
    contextRuntimeConfigAdmitted true cfgTh maxTh cfgLim maxLim reqAux auxSep reqGuard guardInst = false := by
  have hnot : ¬ (cfgTh ≤ maxTh) := Nat.not_le.mpr h
  simp [contextRuntimeConfigAdmitted, hnot]

theorem contextRuntimeConfigAdmitted_msg_limit_zero_false
    (cfgTh maxTh maxLim : Nat) (reqAux auxSep reqGuard guardInst : Bool) :
    contextRuntimeConfigAdmitted true cfgTh maxTh 0 maxLim reqAux auxSep reqGuard guardInst = false := by
  simp [contextRuntimeConfigAdmitted]

theorem contextRuntimeConfigAdmitted_msg_limit_exceeded_false
    (cfgTh maxTh cfgLim maxLim : Nat) (reqAux auxSep reqGuard guardInst : Bool)
    (h : maxLim < cfgLim) :
    contextRuntimeConfigAdmitted true cfgTh maxTh cfgLim maxLim reqAux auxSep reqGuard guardInst = false := by
  have hnot : ¬ (cfgLim ≤ maxLim) := Nat.not_le.mpr h
  simp [contextRuntimeConfigAdmitted, hnot]

theorem contextRuntimeConfigAdmitted_aux_unseparated_false
    (cfgTh maxTh cfgLim maxLim : Nat) (reqGuard guardInst : Bool) :
    contextRuntimeConfigAdmitted true cfgTh maxTh cfgLim maxLim true false reqGuard guardInst = false := by
  simp [contextRuntimeConfigAdmitted]

theorem contextRuntimeConfigAdmitted_poison_guard_missing_false
    (cfgTh maxTh cfgLim maxLim : Nat) (reqAux auxSep : Bool) :
    contextRuntimeConfigAdmitted true cfgTh maxTh cfgLim maxLim reqAux auxSep true false = false := by
  simp [contextRuntimeConfigAdmitted]

theorem contextRuntimeConfigAdmitted_sound
    (cfgTh maxTh cfgLim maxLim : Nat) (reqAux auxSep reqGuard guardInst : Bool)
    (h : contextRuntimeConfigAdmitted true cfgTh maxTh cfgLim maxLim reqAux auxSep reqGuard guardInst = true) :
    1 ≤ cfgTh ∧ cfgTh ≤ maxTh
    ∧ 1 ≤ cfgLim ∧ cfgLim ≤ maxLim
    ∧ (reqAux = true → auxSep = true)
    ∧ (reqGuard = true → guardInst = true) := by
  unfold contextRuntimeConfigAdmitted at h
  simp only [Bool.not_true, Bool.false_or, Bool.and_eq_true, decide_eq_true_eq] at h
  rcases h with ⟨⟨⟨⟨⟨ht1, ht2⟩, hl1⟩, hl2⟩, haux⟩, hguard⟩
  refine ⟨ht1, ht2, hl1, hl2, ?_, ?_⟩
  · intro hra
    rw [hra] at haux
    simp only [Bool.not_true, Bool.false_or] at haux
    exact haux
  · intro hrg
    rw [hrg] at hguard
    simp only [Bool.not_true, Bool.false_or] at hguard
    exact hguard

end BirkinSpec
