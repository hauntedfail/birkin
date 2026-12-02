/-
  BirkinSpec.SkillRoutingContract — Formally verified fail-closed fleet skill
  routing bounds, turn-start hint budget, and one-shot pre-tool gate invariants
  for Hermes Agent runtimes.

  Proves:
  1. Static policy rejects skills.index_desc_limit below min or above max,
     excessive skills.auto_load counts, or missing pre_llm_call / post_tool_call
     plugin hooks.
  2. Turn-start skill hint emission produces nothing for trivial/casual messages,
     never re-emits an already-loaded skill, and stays strictly within maxHints.
  3. The one-shot pre-tool domain gate never blocks an uninstalled skill,
     never blocks an already-loaded skill, and never blocks a second time for
     the same (session, skill) pair.
-/

namespace BirkinSpec

/-- Evaluated Hermes runtime configuration for fleet skill routing. -/
structure SkillRoutingInput where
  indexDescLimit : Nat
  minIndexDescLimit : Nat
  maxIndexDescLimit : Nat
  autoLoadCount : Nat
  maxAutoLoadSkills : Nat
  pluginPreLlmHookEnabled : Bool
  pluginPostToolHookEnabled : Bool
  deriving DecidableEq, Repr

/-- Fail-closed static admission predicate for fleet skill routing policy. -/
def skillRoutingAdmitted (s : SkillRoutingInput) : Bool :=
  decide (s.minIndexDescLimit ≤ s.indexDescLimit)
  && decide (s.indexDescLimit ≤ s.maxIndexDescLimit)
  && decide (s.autoLoadCount ≤ s.maxAutoLoadSkills)
  && s.pluginPreLlmHookEnabled
  && s.pluginPostToolHookEnabled

/-- Per-candidate turn-start skill hint eligibility predicate. -/
def skillHintEmitted
    (isTrivial : Bool)
    (alreadyLoaded : Bool)
    (scoreQualifies : Bool)
    (emittedSoFar maxHints : Nat) : Bool :=
  (!isTrivial)
  && (!alreadyLoaded)
  && scoreQualifies
  && decide (emittedSoFar < maxHints)

/-- Aggregate per-turn skill hint budget admission predicate. -/
def skillHintBudgetAdmitted
    (isTrivial : Bool)
    (emittedCount maxHints : Nat)
    (containsLoaded : Bool) : Bool :=
  (if isTrivial then decide (emittedCount = 0) else true)
  && (!containsLoaded)
  && decide (emittedCount ≤ maxHints)

/-- Deterministic one-shot pre-tool domain gate for a (session, skill) pair. -/
def skillToolGateBlocks
    (skillInstalled : Bool)
    (alreadyLoaded : Bool)
    (alreadyBlockedOnce : Bool) : Bool :=
  skillInstalled && (!alreadyLoaded) && (!alreadyBlockedOnce)

theorem skillRoutingAdmitted_desc_too_low_false (s : SkillRoutingInput)
    (h : s.indexDescLimit < s.minIndexDescLimit) :
    skillRoutingAdmitted s = false := by
  have hnot : ¬ (s.minIndexDescLimit ≤ s.indexDescLimit) := Nat.not_le.mpr h
  simp [skillRoutingAdmitted, hnot]

theorem skillRoutingAdmitted_desc_too_high_false (s : SkillRoutingInput)
    (h : s.maxIndexDescLimit < s.indexDescLimit) :
    skillRoutingAdmitted s = false := by
  have hnot : ¬ (s.indexDescLimit ≤ s.maxIndexDescLimit) := Nat.not_le.mpr h
  simp [skillRoutingAdmitted, hnot]

theorem skillRoutingAdmitted_auto_load_excessive_false (s : SkillRoutingInput)
    (h : s.maxAutoLoadSkills < s.autoLoadCount) :
    skillRoutingAdmitted s = false := by
  have hnot : ¬ (s.autoLoadCount ≤ s.maxAutoLoadSkills) := Nat.not_le.mpr h
  simp [skillRoutingAdmitted, hnot]

theorem skillRoutingAdmitted_pre_llm_hook_missing_false (s : SkillRoutingInput)
    (h : s.pluginPreLlmHookEnabled = false) :
    skillRoutingAdmitted s = false := by
  simp [skillRoutingAdmitted, h]

theorem skillRoutingAdmitted_post_tool_hook_missing_false (s : SkillRoutingInput)
    (h : s.pluginPostToolHookEnabled = false) :
    skillRoutingAdmitted s = false := by
  simp [skillRoutingAdmitted, h]

theorem skillRoutingAdmitted_sound (s : SkillRoutingInput)
    (h : skillRoutingAdmitted s = true) :
    s.minIndexDescLimit ≤ s.indexDescLimit
    ∧ s.indexDescLimit ≤ s.maxIndexDescLimit
    ∧ s.autoLoadCount ≤ s.maxAutoLoadSkills
    ∧ s.pluginPreLlmHookEnabled = true
    ∧ s.pluginPostToolHookEnabled = true := by
  unfold skillRoutingAdmitted at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  rcases h with ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩
  exact ⟨h1, h2, h3, h4, h5⟩

theorem skillHintEmitted_trivial_false
    (alreadyLoaded scoreQualifies : Bool)
    (emittedSoFar maxHints : Nat) :
    skillHintEmitted true alreadyLoaded scoreQualifies emittedSoFar maxHints = false := by
  simp [skillHintEmitted]

theorem skillHintEmitted_loaded_false
    (isTrivial scoreQualifies : Bool)
    (emittedSoFar maxHints : Nat) :
    skillHintEmitted isTrivial true scoreQualifies emittedSoFar maxHints = false := by
  simp [skillHintEmitted]

theorem skillHintEmitted_budget_full_false
    (isTrivial alreadyLoaded scoreQualifies : Bool)
    (emittedSoFar maxHints : Nat)
    (h : maxHints ≤ emittedSoFar) :
    skillHintEmitted isTrivial alreadyLoaded scoreQualifies emittedSoFar maxHints = false := by
  have hnot : ¬ (emittedSoFar < maxHints) := Nat.not_lt.mpr h
  simp [skillHintEmitted, hnot]

theorem skillHintEmitted_sound
    (isTrivial alreadyLoaded scoreQualifies : Bool)
    (emittedSoFar maxHints : Nat)
    (h : skillHintEmitted isTrivial alreadyLoaded scoreQualifies emittedSoFar maxHints = true) :
    isTrivial = false
    ∧ alreadyLoaded = false
    ∧ scoreQualifies = true
    ∧ emittedSoFar < maxHints := by
  unfold skillHintEmitted at h
  simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at h
  rcases h with ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩
  exact ⟨h1, h2, h3, h4⟩

theorem skillHintBudgetAdmitted_trivial_nonzero_false
    (emittedCount maxHints : Nat)
    (containsLoaded : Bool)
    (h : 0 < emittedCount) :
    skillHintBudgetAdmitted true emittedCount maxHints containsLoaded = false := by
  have hne : emittedCount ≠ 0 := Nat.ne_of_gt h
  simp [skillHintBudgetAdmitted, hne]

theorem skillHintBudgetAdmitted_contains_loaded_false
    (isTrivial : Bool)
    (emittedCount maxHints : Nat) :
    skillHintBudgetAdmitted isTrivial emittedCount maxHints true = false := by
  simp [skillHintBudgetAdmitted]

theorem skillHintBudgetAdmitted_exceeds_max_false
    (isTrivial : Bool)
    (emittedCount maxHints : Nat)
    (containsLoaded : Bool)
    (h : maxHints < emittedCount) :
    skillHintBudgetAdmitted isTrivial emittedCount maxHints containsLoaded = false := by
  have hnot : ¬ (emittedCount ≤ maxHints) := Nat.not_le.mpr h
  simp [skillHintBudgetAdmitted, hnot]

theorem skillHintBudgetAdmitted_sound
    (isTrivial : Bool)
    (emittedCount maxHints : Nat)
    (containsLoaded : Bool)
    (h : skillHintBudgetAdmitted isTrivial emittedCount maxHints containsLoaded = true) :
    (isTrivial = true → emittedCount = 0)
    ∧ containsLoaded = false
    ∧ emittedCount ≤ maxHints := by
  unfold skillHintBudgetAdmitted at h
  cases isTrivial with
  | false =>
    simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at h
    rcases h with ⟨⟨_, h2⟩, h3⟩
    exact ⟨(fun ht => by cases ht), h2, h3⟩
  | true =>
    simp only [↓reduceIte, Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at h
    rcases h with ⟨⟨h1, h2⟩, h3⟩
    exact ⟨(fun _ => h1), h2, h3⟩

theorem skillToolGateBlocks_uninstalled_false
    (alreadyLoaded alreadyBlockedOnce : Bool) :
    skillToolGateBlocks false alreadyLoaded alreadyBlockedOnce = false := by
  simp [skillToolGateBlocks]

theorem skillToolGateBlocks_loaded_false
    (skillInstalled alreadyBlockedOnce : Bool) :
    skillToolGateBlocks skillInstalled true alreadyBlockedOnce = false := by
  simp [skillToolGateBlocks]

theorem skillToolGateBlocks_second_time_false
    (skillInstalled alreadyLoaded : Bool) :
    skillToolGateBlocks skillInstalled alreadyLoaded true = false := by
  simp [skillToolGateBlocks]

theorem skillToolGateBlocks_iff
    (skillInstalled alreadyLoaded alreadyBlockedOnce : Bool) :
    skillToolGateBlocks skillInstalled alreadyLoaded alreadyBlockedOnce = true ↔
      skillInstalled = true ∧ alreadyLoaded = false ∧ alreadyBlockedOnce = false := by
  unfold skillToolGateBlocks
  simp [Bool.and_eq_true, and_assoc]

end BirkinSpec
