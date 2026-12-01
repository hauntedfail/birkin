/-
  BirkinSpec.ScriptGuardContract — Formally verified fail-closed script hygiene
  pre-tool guard invariants for Windows PowerShell and delivery automation.

  Proves:
  1. Non-ASCII bytes in PowerShell scripts are always rejected.
  2. Debug dry-run / -Apply gating banners in release scripts are rejected.
  3. Unbounded Add-WindowsCapability -Online invocations are rejected.
  4. Unguarded writes to OS-protected Windows registry keys are rejected.
  5. Crammed multi-statement inline one-liners with unguarded mutating cmdlets
     are rejected.
  6. Admission holds only when every hygiene invariant holds simultaneously.
-/

namespace BirkinSpec

/-- Evaluated script hygiene flags produced by deterministic static scanning. -/
structure ScriptHygieneInput where
  asciiClean : Bool
  noDebugDryRunGate : Bool
  boundedCapabilities : Bool
  protectedRegGuarded : Bool
  noCrammedUnguardedOneliner : Bool
  deriving DecidableEq, Repr

/-- Fail-closed admission predicate for script-hygiene pre-tool checks. -/
def scriptHygieneAdmitted (s : ScriptHygieneInput) : Bool :=
  s.asciiClean
  && s.noDebugDryRunGate
  && s.boundedCapabilities
  && s.protectedRegGuarded
  && s.noCrammedUnguardedOneliner

theorem scriptHygieneAdmitted_non_ascii_false (s : ScriptHygieneInput)
    (h : s.asciiClean = false) :
    scriptHygieneAdmitted s = false := by
  simp [scriptHygieneAdmitted, h]

theorem scriptHygieneAdmitted_debug_dryrun_false (s : ScriptHygieneInput)
    (h : s.noDebugDryRunGate = false) :
    scriptHygieneAdmitted s = false := by
  simp [scriptHygieneAdmitted, h]

theorem scriptHygieneAdmitted_unbounded_capability_false (s : ScriptHygieneInput)
    (h : s.boundedCapabilities = false) :
    scriptHygieneAdmitted s = false := by
  simp [scriptHygieneAdmitted, h]

theorem scriptHygieneAdmitted_unguarded_protected_reg_false (s : ScriptHygieneInput)
    (h : s.protectedRegGuarded = false) :
    scriptHygieneAdmitted s = false := by
  simp [scriptHygieneAdmitted, h]

theorem scriptHygieneAdmitted_crammed_oneliner_false (s : ScriptHygieneInput)
    (h : s.noCrammedUnguardedOneliner = false) :
    scriptHygieneAdmitted s = false := by
  simp [scriptHygieneAdmitted, h]

theorem scriptHygieneAdmitted_sound (s : ScriptHygieneInput)
    (h : scriptHygieneAdmitted s = true) :
    s.asciiClean = true
    ∧ s.noDebugDryRunGate = true
    ∧ s.boundedCapabilities = true
    ∧ s.protectedRegGuarded = true
    ∧ s.noCrammedUnguardedOneliner = true := by
  unfold scriptHygieneAdmitted at h
  simp only [Bool.and_eq_true] at h
  rcases h with ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩
  exact ⟨h1, h2, h3, h4, h5⟩

end BirkinSpec
