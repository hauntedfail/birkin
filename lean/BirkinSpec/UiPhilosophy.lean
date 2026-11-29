/-
  BirkinSpec.UiPhilosophy — Formally verified global UI philosophy and
  visual-entity fidelity invariants.

  Encodes the universal software-development UI contract enforced across every
  Web/UI repository audited by Birkin:
  1. Design-system unity, real-browser verification, and fingerprinted rendered
     audits are mandatory (no empty or partial UI gates).
  2. Native browser dialogs, manual refresh chores, opacity contrast dimming,
     and broken images are unconditionally rejected.
  3. Domain entities with inherent visual identity (commerce purchases,
     wishlist items, catalogs, media collections) must bind and render real
     visual media above the minimum visual prominence floor and must never be
     collapsed into text-only list components.
-/

namespace BirkinSpec

/-- Global rendered & static budget for visual-entity routes (commerce, catalog, media). -/
structure VisualEntityBudget where
  minVisualMediaItems : Nat
  minMediaWidthPx : Nat
  minMediaHeightPx : Nat
  minMediaCoveragePct : Nat
  requireLoadedImages : Bool
  deriving DecidableEq, Repr

/-- Source-extracted + real-browser DOM evidence for a visual-entity route. -/
structure VisualEntityEvidence where
  bindsMediaInSource : Bool
  textOnlyListLock : Bool
  visualMediaCount : Nat
  loadedImageCount : Nat
  brokenImageCount : Nat
  minMediaWidthPx : Nat
  minMediaHeightPx : Nat
  mediaCoveragePct : Nat
  deriving DecidableEq, Repr

/-- Repository-level global UI philosophy admission record. -/
structure UiPhilosophyContract where
  hasDesignSystemSpec : Bool
  hasBrowserVerify : Bool
  hasRenderedAuditProof : Bool
  nativeDialogViolations : Nat
  manualRefreshViolations : Nat
  opacityDimmingViolations : Nat
  brokenImageCount : Nat
  undeclaredVisualRoutes : Nat
  failedVisualRoutes : Nat
  deriving DecidableEq, Repr

/-- Fail-closed acceptance predicate for a visual-entity route. -/
def visualEntityAdmitted (b : VisualEntityBudget) (e : VisualEntityEvidence) : Bool :=
  e.bindsMediaInSource &&
  (!e.textOnlyListLock) &&
  decide (e.brokenImageCount = 0) &&
  decide (e.visualMediaCount ≥ b.minVisualMediaItems) &&
  decide (e.minMediaWidthPx ≥ b.minMediaWidthPx) &&
  decide (e.minMediaHeightPx ≥ b.minMediaHeightPx) &&
  decide (e.mediaCoveragePct ≥ b.minMediaCoveragePct) &&
  (!b.requireLoadedImages || decide (e.loadedImageCount > 0))

/-- Fail-closed global UI philosophy admission predicate for Web/UI repositories. -/
def uiPhilosophyAdmitted (c : UiPhilosophyContract) : Bool :=
  c.hasDesignSystemSpec &&
  c.hasBrowserVerify &&
  c.hasRenderedAuditProof &&
  decide (c.nativeDialogViolations = 0) &&
  decide (c.manualRefreshViolations = 0) &&
  decide (c.opacityDimmingViolations = 0) &&
  decide (c.brokenImageCount = 0) &&
  decide (c.undeclaredVisualRoutes = 0) &&
  decide (c.failedVisualRoutes = 0)

theorem visualEntityAdmitted_rejects_unbound_source
    (b : VisualEntityBudget) (e : VisualEntityEvidence)
    (h : e.bindsMediaInSource = false) :
    visualEntityAdmitted b e = false := by
  simp [visualEntityAdmitted, h]

theorem visualEntityAdmitted_rejects_text_only_lock
    (b : VisualEntityBudget) (e : VisualEntityEvidence)
    (h : e.textOnlyListLock = true) :
    visualEntityAdmitted b e = false := by
  simp [visualEntityAdmitted, h]

theorem visualEntityAdmitted_rejects_broken_images
    (b : VisualEntityBudget) (e : VisualEntityEvidence)
    (h : e.brokenImageCount > 0) :
    visualEntityAdmitted b e = false := by
  have hne : e.brokenImageCount ≠ 0 := Nat.ne_of_gt h
  simp [visualEntityAdmitted, hne]

theorem visualEntityAdmitted_rejects_undersized_media
    (b : VisualEntityBudget) (e : VisualEntityEvidence)
    (h : e.minMediaWidthPx < b.minMediaWidthPx ∨ e.minMediaHeightPx < b.minMediaHeightPx) :
    visualEntityAdmitted b e = false := by
  cases h with
  | inl hw =>
    have hnot : ¬ (e.minMediaWidthPx ≥ b.minMediaWidthPx) := Nat.not_le_of_gt hw
    simp [visualEntityAdmitted, hnot]
  | inr hh =>
    have hnot : ¬ (e.minMediaHeightPx ≥ b.minMediaHeightPx) := Nat.not_le_of_gt hh
    simp [visualEntityAdmitted, hnot]

theorem visualEntityAdmitted_sound
    {b : VisualEntityBudget} {e : VisualEntityEvidence}
    (h : visualEntityAdmitted b e = true) :
    e.bindsMediaInSource = true ∧
    e.textOnlyListLock = false ∧
    e.brokenImageCount = 0 ∧
    e.visualMediaCount ≥ b.minVisualMediaItems ∧
    e.minMediaWidthPx ≥ b.minMediaWidthPx ∧
    e.minMediaHeightPx ≥ b.minMediaHeightPx ∧
    e.mediaCoveragePct ≥ b.minMediaCoveragePct := by
  unfold visualEntityAdmitted at h
  simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at h
  exact ⟨h.1.1.1.1.1.1.1, h.1.1.1.1.1.1.2, h.1.1.1.1.1.2, h.1.1.1.1.2, h.1.1.1.2, h.1.1.2, h.1.2⟩

theorem uiPhilosophyAdmitted_rejects_missing_design_system
    (c : UiPhilosophyContract) (h : c.hasDesignSystemSpec = false) :
    uiPhilosophyAdmitted c = false := by
  simp [uiPhilosophyAdmitted, h]

theorem uiPhilosophyAdmitted_rejects_missing_browser_verify
    (c : UiPhilosophyContract) (h : c.hasBrowserVerify = false) :
    uiPhilosophyAdmitted c = false := by
  simp [uiPhilosophyAdmitted, h]

theorem uiPhilosophyAdmitted_rejects_missing_rendered_audit
    (c : UiPhilosophyContract) (h : c.hasRenderedAuditProof = false) :
    uiPhilosophyAdmitted c = false := by
  simp [uiPhilosophyAdmitted, h]

theorem uiPhilosophyAdmitted_rejects_native_dialogs
    (c : UiPhilosophyContract) (h : c.nativeDialogViolations > 0) :
    uiPhilosophyAdmitted c = false := by
  have hne : c.nativeDialogViolations ≠ 0 := Nat.ne_of_gt h
  simp [uiPhilosophyAdmitted, hne]

theorem uiPhilosophyAdmitted_rejects_manual_refresh
    (c : UiPhilosophyContract) (h : c.manualRefreshViolations > 0) :
    uiPhilosophyAdmitted c = false := by
  have hne : c.manualRefreshViolations ≠ 0 := Nat.ne_of_gt h
  simp [uiPhilosophyAdmitted, hne]

theorem uiPhilosophyAdmitted_rejects_undeclared_visual_routes
    (c : UiPhilosophyContract) (h : c.undeclaredVisualRoutes > 0) :
    uiPhilosophyAdmitted c = false := by
  have hne : c.undeclaredVisualRoutes ≠ 0 := Nat.ne_of_gt h
  simp [uiPhilosophyAdmitted, hne]

theorem uiPhilosophyAdmitted_rejects_failed_visual_routes
    (c : UiPhilosophyContract) (h : c.failedVisualRoutes > 0) :
    uiPhilosophyAdmitted c = false := by
  have hne : c.failedVisualRoutes ≠ 0 := Nat.ne_of_gt h
  simp [uiPhilosophyAdmitted, hne]

theorem uiPhilosophyAdmitted_sound
    {c : UiPhilosophyContract} (h : uiPhilosophyAdmitted c = true) :
    c.hasDesignSystemSpec = true ∧
    c.hasBrowserVerify = true ∧
    c.hasRenderedAuditProof = true ∧
    c.nativeDialogViolations = 0 ∧
    c.manualRefreshViolations = 0 ∧
    c.opacityDimmingViolations = 0 ∧
    c.brokenImageCount = 0 ∧
    c.undeclaredVisualRoutes = 0 ∧
    c.failedVisualRoutes = 0 := by
  unfold uiPhilosophyAdmitted at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  exact ⟨h.1.1.1.1.1.1.1.1, h.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.2, h.1.1.1.1.1.2, h.1.1.1.1.2, h.1.1.1.2, h.1.1.2, h.1.2, h.2⟩

end BirkinSpec
