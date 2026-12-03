/-
  BirkinSpec.LoopEnforcementContract — Formally verified fail-closed agent-loop
  enforcement policy bounds, uninitialized-repository edit gating, and parent
  orchestration edit-breadth gating invariants for Hermes Agent runtimes.

  Proves:
  1. Static policy rejects maxInlineEditFiles = 0, maxInlineSubsystems < 2, or
     missing pre_tool_call / post_tool_call / pre_verify plugin hooks.
  2. Uninitialized-repository edit gating never blocks repositories with a
     Birkin spec, bootstrap/planning paths, or edits outside a Git repository,
     and blocks if and only if all five fail-closed conditions hold.
  3. Parent orchestration edit-breadth gating never blocks subagent sessions,
     plan/doc paths, orchestrated sessions, or edits within budget, and always
     blocks unorchestrated parent code edits exceeding either budget bound.
-/

namespace BirkinSpec

/-- Evaluated Hermes runtime configuration for agent-loop enforcement. -/
structure LoopEnforcementPolicyInput where
  maxInlineEditFiles : Nat
  maxInlineSubsystems : Nat
  pluginPreToolHookEnabled : Bool
  pluginPostToolHookEnabled : Bool
  pluginPreVerifyHookEnabled : Bool
  deriving DecidableEq, Repr

/-- Fail-closed static admission predicate for agent-loop enforcement policy. -/
def loopEnforcementPolicyAdmitted (p : LoopEnforcementPolicyInput) : Bool :=
  decide (1 ≤ p.maxInlineEditFiles)
  && decide (2 ≤ p.maxInlineSubsystems)
  && p.pluginPreToolHookEnabled
  && p.pluginPostToolHookEnabled
  && p.pluginPreVerifyHookEnabled

/-- Deterministic pre-tool gate blocking production edits in uninitialized Git repositories. -/
def uninitializedRepoEditBlocked
    (enforceLoopGates requireSpecOnEdit insideGitRepo hasBirkinSpec isBootstrapPath : Bool) : Bool :=
  enforceLoopGates
  && requireSpecOnEdit
  && insideGitRepo
  && (!hasBirkinSpec)
  && (!isBootstrapPath)

/-- Deterministic pre-tool gate blocking unorchestrated parent edits beyond inline budgets. -/
def orchestrationGateBlocked
    (enforceLoopGates enforceOrchestration isSubagent isPlanOrDocPath hasOrchestrationEvidence : Bool)
    (editedFilesAfter maxInlineEditFiles subsystemsAfter maxInlineSubsystems : Nat) : Bool :=
  enforceLoopGates
  && enforceOrchestration
  && (!isSubagent)
  && (!isPlanOrDocPath)
  && (!hasOrchestrationEvidence)
  && (decide (maxInlineEditFiles < editedFilesAfter)
      || decide (maxInlineSubsystems ≤ subsystemsAfter))

theorem loopEnforcementPolicyAdmitted_files_zero_false (p : LoopEnforcementPolicyInput)
    (h : p.maxInlineEditFiles = 0) :
    loopEnforcementPolicyAdmitted p = false := by
  simp [loopEnforcementPolicyAdmitted, h]

theorem loopEnforcementPolicyAdmitted_subsystems_lt_two_false (p : LoopEnforcementPolicyInput)
    (h : p.maxInlineSubsystems < 2) :
    loopEnforcementPolicyAdmitted p = false := by
  have hnot : ¬ (2 ≤ p.maxInlineSubsystems) := Nat.not_le.mpr h
  simp [loopEnforcementPolicyAdmitted, hnot]

theorem loopEnforcementPolicyAdmitted_pre_tool_missing_false (p : LoopEnforcementPolicyInput)
    (h : p.pluginPreToolHookEnabled = false) :
    loopEnforcementPolicyAdmitted p = false := by
  simp [loopEnforcementPolicyAdmitted, h]

theorem loopEnforcementPolicyAdmitted_post_tool_missing_false (p : LoopEnforcementPolicyInput)
    (h : p.pluginPostToolHookEnabled = false) :
    loopEnforcementPolicyAdmitted p = false := by
  simp [loopEnforcementPolicyAdmitted, h]

theorem loopEnforcementPolicyAdmitted_pre_verify_missing_false (p : LoopEnforcementPolicyInput)
    (h : p.pluginPreVerifyHookEnabled = false) :
    loopEnforcementPolicyAdmitted p = false := by
  simp [loopEnforcementPolicyAdmitted, h]

theorem loopEnforcementPolicyAdmitted_sound (p : LoopEnforcementPolicyInput)
    (h : loopEnforcementPolicyAdmitted p = true) :
    1 ≤ p.maxInlineEditFiles
    ∧ 2 ≤ p.maxInlineSubsystems
    ∧ p.pluginPreToolHookEnabled = true
    ∧ p.pluginPostToolHookEnabled = true
    ∧ p.pluginPreVerifyHookEnabled = true := by
  unfold loopEnforcementPolicyAdmitted at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  rcases h with ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩
  exact ⟨h1, h2, h3, h4, h5⟩

theorem uninitializedRepoEditBlocked_has_spec_false
    (enforceLoopGates requireSpecOnEdit insideGitRepo isBootstrapPath : Bool) :
    uninitializedRepoEditBlocked enforceLoopGates requireSpecOnEdit insideGitRepo true isBootstrapPath = false := by
  simp [uninitializedRepoEditBlocked]

theorem uninitializedRepoEditBlocked_bootstrap_false
    (enforceLoopGates requireSpecOnEdit insideGitRepo hasBirkinSpec : Bool) :
    uninitializedRepoEditBlocked enforceLoopGates requireSpecOnEdit insideGitRepo hasBirkinSpec true = false := by
  simp [uninitializedRepoEditBlocked]

theorem uninitializedRepoEditBlocked_outside_git_false
    (enforceLoopGates requireSpecOnEdit hasBirkinSpec isBootstrapPath : Bool) :
    uninitializedRepoEditBlocked enforceLoopGates requireSpecOnEdit false hasBirkinSpec isBootstrapPath = false := by
  simp [uninitializedRepoEditBlocked]

theorem uninitializedRepoEditBlocked_iff
    (enforceLoopGates requireSpecOnEdit insideGitRepo hasBirkinSpec isBootstrapPath : Bool) :
    uninitializedRepoEditBlocked enforceLoopGates requireSpecOnEdit insideGitRepo hasBirkinSpec isBootstrapPath = true ↔
      enforceLoopGates = true
      ∧ requireSpecOnEdit = true
      ∧ insideGitRepo = true
      ∧ hasBirkinSpec = false
      ∧ isBootstrapPath = false := by
  unfold uninitializedRepoEditBlocked
  simp [Bool.and_eq_true, and_assoc]

theorem orchestrationGateBlocked_subagent_false
    (enforceLoopGates enforceOrchestration isPlanOrDocPath hasOrchestrationEvidence : Bool)
    (editedFilesAfter maxInlineEditFiles subsystemsAfter maxInlineSubsystems : Nat) :
    orchestrationGateBlocked enforceLoopGates enforceOrchestration true isPlanOrDocPath hasOrchestrationEvidence
      editedFilesAfter maxInlineEditFiles subsystemsAfter maxInlineSubsystems = false := by
  simp [orchestrationGateBlocked]

theorem orchestrationGateBlocked_plan_or_doc_false
    (enforceLoopGates enforceOrchestration isSubagent hasOrchestrationEvidence : Bool)
    (editedFilesAfter maxInlineEditFiles subsystemsAfter maxInlineSubsystems : Nat) :
    orchestrationGateBlocked enforceLoopGates enforceOrchestration isSubagent true hasOrchestrationEvidence
      editedFilesAfter maxInlineEditFiles subsystemsAfter maxInlineSubsystems = false := by
  simp [orchestrationGateBlocked]

theorem orchestrationGateBlocked_orchestrated_false
    (enforceLoopGates enforceOrchestration isSubagent isPlanOrDocPath : Bool)
    (editedFilesAfter maxInlineEditFiles subsystemsAfter maxInlineSubsystems : Nat) :
    orchestrationGateBlocked enforceLoopGates enforceOrchestration isSubagent isPlanOrDocPath true
      editedFilesAfter maxInlineEditFiles subsystemsAfter maxInlineSubsystems = false := by
  simp [orchestrationGateBlocked]

theorem orchestrationGateBlocked_within_budget_false
    (enforceLoopGates enforceOrchestration isSubagent isPlanOrDocPath hasOrchestrationEvidence : Bool)
    (editedFilesAfter maxInlineEditFiles subsystemsAfter maxInlineSubsystems : Nat)
    (hfiles : editedFilesAfter ≤ maxInlineEditFiles)
    (hsubs : subsystemsAfter < maxInlineSubsystems) :
    orchestrationGateBlocked enforceLoopGates enforceOrchestration isSubagent isPlanOrDocPath hasOrchestrationEvidence
      editedFilesAfter maxInlineEditFiles subsystemsAfter maxInlineSubsystems = false := by
  have hnotFiles : ¬ (maxInlineEditFiles < editedFilesAfter) := Nat.not_lt.mpr hfiles
  have hnotSubs : ¬ (maxInlineSubsystems ≤ subsystemsAfter) := Nat.not_le.mpr hsubs
  simp [orchestrationGateBlocked, hnotFiles, hnotSubs]

theorem orchestrationGateBlocked_exceeds_files_true
    (editedFilesAfter maxInlineEditFiles subsystemsAfter maxInlineSubsystems : Nat)
    (hfiles : maxInlineEditFiles < editedFilesAfter) :
    orchestrationGateBlocked true true false false false
      editedFilesAfter maxInlineEditFiles subsystemsAfter maxInlineSubsystems = true := by
  simp [orchestrationGateBlocked, hfiles]

theorem orchestrationGateBlocked_exceeds_subsystems_true
    (editedFilesAfter maxInlineEditFiles subsystemsAfter maxInlineSubsystems : Nat)
    (hsubs : maxInlineSubsystems ≤ subsystemsAfter) :
    orchestrationGateBlocked true true false false false
      editedFilesAfter maxInlineEditFiles subsystemsAfter maxInlineSubsystems = true := by
  simp [orchestrationGateBlocked, hsubs]

end BirkinSpec
