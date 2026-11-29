/-
  BirkinSpec.OpsAdmission — Formally verified operational blocker/escalation admission
  and live service cutover/reload freshness contracts.

  Proves fail-closed properties preventing unverified assumptions and incomplete cutovers:
  1. Any unverified assumption or zero observed premises blocks escalating a blocker.
  2. Any unexhausted authorized remediation path blocks escalating a blocker.
  3. Service-reload blockers require inspected unit and process-owner state and fail
     whenever a self-service reload path exists (caller-owned auto-restarting process,
     passwordless sudo, or manageable user unit).
  4. Service cutover admission requires valid config, active service, reloaded config
     (process started at or after config mtime), healthy origin, and passing edge probe.
  5. An edge authentication redirect (e.g. Cloudflare Access 302) alone never suffices
     when config reload freshness or origin health is unverified.
-/

namespace BirkinSpec

inductive BlockerKind where
  | serviceReload
  | missingCredential
  | externalApproval
  | ambiguousScope
  | upstreamOutage
  deriving DecidableEq, Repr

structure BlockerEvidence where
  kind                      : BlockerKind
  observedPremises          : Nat
  unverifiedAssumptions     : Nat
  remainingAuthorizedPaths  : Nat
  unitInspected             : Bool
  processOwnerInspected     : Bool
  processOwnedByCaller      : Bool
  autoRestartEnabled        : Bool
  sudoNoninteractiveAllowed : Bool
  userUnitManageable        : Bool
  deriving DecidableEq, Repr

def selfReloadAvailable (ev : BlockerEvidence) : Bool :=
  (ev.processOwnedByCaller && ev.autoRestartEnabled)
  || ev.sudoNoninteractiveAllowed
  || ev.userUnitManageable

def serviceReloadBlockerValid (ev : BlockerEvidence) : Bool :=
  ev.unitInspected && ev.processOwnerInspected && !selfReloadAvailable ev

def blockerBaseValid (ev : BlockerEvidence) : Bool :=
  decide (0 < ev.observedPremises ∧ ev.unverifiedAssumptions = 0 ∧ ev.remainingAuthorizedPaths = 0)

def blockerAdmitted (ev : BlockerEvidence) : Bool :=
  blockerBaseValid ev && (if ev.kind == .serviceReload then serviceReloadBlockerValid ev else true)

theorem blockerAdmitted_unverified_assumption_false (ev : BlockerEvidence)
    (hu : 0 < ev.unverifiedAssumptions) :
    blockerAdmitted ev = false := by
  have hnot : ¬(0 < ev.observedPremises ∧ ev.unverifiedAssumptions = 0 ∧ ev.remainingAuthorizedPaths = 0) := by
    intro ⟨_, hz, _⟩
    exact Nat.ne_of_gt hu hz
  have hb : blockerBaseValid ev = false := decide_eq_false hnot
  simp [blockerAdmitted, hb]

theorem blockerAdmitted_zero_observed_premises_false (ev : BlockerEvidence)
    (hz : ev.observedPremises = 0) :
    blockerAdmitted ev = false := by
  simp [blockerAdmitted, blockerBaseValid, hz]

theorem blockerAdmitted_remaining_paths_false (ev : BlockerEvidence)
    (hr : 0 < ev.remainingAuthorizedPaths) :
    blockerAdmitted ev = false := by
  have hnot : ¬(0 < ev.observedPremises ∧ ev.unverifiedAssumptions = 0 ∧ ev.remainingAuthorizedPaths = 0) := by
    intro ⟨_, _, hz⟩
    exact Nat.ne_of_gt hr hz
  have hb : blockerBaseValid ev = false := decide_eq_false hnot
  simp [blockerAdmitted, hb]

theorem blockerAdmitted_service_uninspected_false (ev : BlockerEvidence)
    (hk : ev.kind = .serviceReload)
    (hu : ev.unitInspected = false ∨ ev.processOwnerInspected = false) :
    blockerAdmitted ev = false := by
  unfold blockerAdmitted serviceReloadBlockerValid
  rcases hu with h1 | h2
  · simp [hk, h1]
  · simp [hk, h2]

theorem blockerAdmitted_self_reloadable_false (ev : BlockerEvidence)
    (hk : ev.kind = .serviceReload)
    (hs : selfReloadAvailable ev = true) :
    blockerAdmitted ev = false := by
  simp [blockerAdmitted, serviceReloadBlockerValid, hk, hs]

theorem blockerAdmitted_implies_verified_exhaustion (ev : BlockerEvidence)
    (h : blockerAdmitted ev = true) :
    0 < ev.observedPremises ∧ ev.unverifiedAssumptions = 0 ∧ ev.remainingAuthorizedPaths = 0 := by
  unfold blockerAdmitted blockerBaseValid at h
  have hb := (Bool.and_eq_true _ _ |>.mp h).1
  exact of_decide_eq_true hb

structure CutoverEvidence where
  configValid          : Bool
  serviceActive        : Bool
  configReloaded       : Bool
  originHealthy        : Bool
  edgeProbeOk          : Bool
  edgeAuthRedirectOnly : Bool
  deriving DecidableEq, Repr

def cutoverAdmitted (ev : CutoverEvidence) : Bool :=
  ev.configValid
  && ev.serviceActive
  && ev.configReloaded
  && ev.originHealthy
  && ev.edgeProbeOk

theorem cutoverAdmitted_invalid_config_false (ev : CutoverEvidence)
    (hc : ev.configValid = false) :
    cutoverAdmitted ev = false := by
  simp [cutoverAdmitted, hc]

theorem cutoverAdmitted_inactive_service_false (ev : CutoverEvidence)
    (hs : ev.serviceActive = false) :
    cutoverAdmitted ev = false := by
  simp [cutoverAdmitted, hs]

theorem cutoverAdmitted_stale_config_false (ev : CutoverEvidence)
    (hr : ev.configReloaded = false) :
    cutoverAdmitted ev = false := by
  simp [cutoverAdmitted, hr]

theorem cutoverAdmitted_unhealthy_origin_false (ev : CutoverEvidence)
    (ho : ev.originHealthy = false) :
    cutoverAdmitted ev = false := by
  simp [cutoverAdmitted, ho]

theorem cutoverAdmitted_edge_redirect_alone_insufficient (ev : CutoverEvidence)
    (_hredir : ev.edgeAuthRedirectOnly = true)
    (hgap : ev.configReloaded = false ∨ ev.originHealthy = false) :
    cutoverAdmitted ev = false := by
  rcases hgap with hr | ho
  · simp [cutoverAdmitted, hr]
  · simp [cutoverAdmitted, ho]

theorem cutoverAdmitted_implies_live_parity (ev : CutoverEvidence)
    (h : cutoverAdmitted ev = true) :
    ev.configValid = true
    ∧ ev.serviceActive = true
    ∧ ev.configReloaded = true
    ∧ ev.originHealthy = true
    ∧ ev.edgeProbeOk = true := by
  unfold cutoverAdmitted at h
  cases h1 : ev.configValid <;> cases h2 : ev.serviceActive <;>
    cases h3 : ev.configReloaded <;> cases h4 : ev.originHealthy <;>
    cases h5 : ev.edgeProbeOk <;> simp [h1, h2, h3, h4, h5] at h ⊢

end BirkinSpec
