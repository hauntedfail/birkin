/-
  BirkinSpec.LoopConvergence — Formally verified PR CI & review convergence gate.

  Proves fail-closed convergence properties enforced by `birkin loop` and
  optional PR-converged pre-complete gates:
  1. Completion requires a clean tree, verified receipts, and an open/merged PR
     matching local HEAD.
  2. When `requireCi` holds, zero observed checks, pending checks, or failed
     checks prevent convergence.
  3. When `requireZeroUnresolved` holds, unobserved review state, unresolved
     review items, or active `CHANGES_REQUESTED` reviews prevent convergence
     (even when `allowRateLimited = true`).
  4. When rate-limited (`rateLimited = true`), convergence fails closed unless
     explicitly permitted (`allowRateLimited = true`) AND all required evidence
     (including reviews) was actually observed.
  5. The deterministic next-action classifier returns `.done` if and only if
     `loopConverged` holds.
-/

namespace BirkinSpec

inductive LoopNextAction where
  | done
  | fixLocal
  | pushOrOpenPr
  | fixCi
  | fixReviews
  | waitCi
  | waitRateLimit
  deriving DecidableEq, Repr

def loopNextActionWire : LoopNextAction → String
  | .done          => "done"
  | .fixLocal      => "fix_local"
  | .pushOrOpenPr  => "push_or_open_pr"
  | .fixCi         => "fix_ci"
  | .fixReviews    => "fix_reviews"
  | .waitCi        => "wait_ci"
  | .waitRateLimit => "wait_rate_limit"

structure LoopEvidence where
  cleanTree             : Bool
  receiptsVerified      : Bool
  prExists              : Bool
  prOpenOrMerged        : Bool
  prHeadMatches         : Bool
  requireCi             : Bool
  ciChecksObserved      : Nat
  ciPending             : Nat
  ciFailed              : Nat
  requireZeroUnresolved : Bool
  reviewsObserved       : Bool
  unresolvedReviews     : Nat
  changesRequested      : Nat
  rateLimited           : Bool
  allowRateLimited      : Bool
  deriving DecidableEq, Repr

def loopConverged (ev : LoopEvidence) : Bool :=
  ev.cleanTree
  && ev.receiptsVerified
  && ev.prExists
  && ev.prOpenOrMerged
  && ev.prHeadMatches
  && (!ev.requireCi || (decide (0 < ev.ciChecksObserved) && ev.ciPending == 0 && ev.ciFailed == 0))
  && (!ev.requireZeroUnresolved || (ev.reviewsObserved && ev.unresolvedReviews == 0 && ev.changesRequested == 0))
  && (!ev.rateLimited || ev.allowRateLimited)

def loopNextAction (ev : LoopEvidence) : LoopNextAction :=
  if !ev.cleanTree || !ev.receiptsVerified then
    .fixLocal
  else if ev.rateLimited && !ev.allowRateLimited && !ev.prExists then
    .waitRateLimit
  else if !ev.prExists || !ev.prOpenOrMerged || !ev.prHeadMatches then
    .pushOrOpenPr
  else if ev.requireCi && decide (0 < ev.ciFailed) then
    .fixCi
  else if ev.requireZeroUnresolved && (decide (0 < ev.unresolvedReviews) || decide (0 < ev.changesRequested)) then
    .fixReviews
  else if ev.requireCi && (decide (0 < ev.ciPending) || ev.ciChecksObserved == 0) then
    .waitCi
  else if ev.requireZeroUnresolved && !ev.reviewsObserved then
    if ev.rateLimited then .waitRateLimit else .fixReviews
  else if ev.rateLimited && !ev.allowRateLimited then
    .waitRateLimit
  else
    .done

theorem loopConverged_dirty_tree_false (ev : LoopEvidence)
    (hd : ev.cleanTree = false) :
    loopConverged ev = false := by
  simp [loopConverged, hd]

theorem loopConverged_unverified_receipts_false (ev : LoopEvidence)
    (hr : ev.receiptsVerified = false) :
    loopConverged ev = false := by
  simp [loopConverged, hr]

theorem loopConverged_missing_pr_false (ev : LoopEvidence)
    (hp : ev.prExists = false) :
    loopConverged ev = false := by
  simp [loopConverged, hp]

theorem loopConverged_head_mismatch_false (ev : LoopEvidence)
    (hm : ev.prHeadMatches = false) :
    loopConverged ev = false := by
  simp [loopConverged, hm]

theorem loopConverged_ci_failed_false (ev : LoopEvidence)
    (hci : ev.requireCi = true)
    (hf : 0 < ev.ciFailed) :
    loopConverged ev = false := by
  have hne : (ev.ciFailed == 0) = false := by
    cases h : ev.ciFailed with
    | zero => omega
    | succ _ => rfl
  simp [loopConverged, hci, hne]

theorem loopConverged_ci_pending_false (ev : LoopEvidence)
    (hci : ev.requireCi = true)
    (hp : 0 < ev.ciPending) :
    loopConverged ev = false := by
  have hne : (ev.ciPending == 0) = false := by
    cases h : ev.ciPending with
    | zero => omega
    | succ _ => rfl
  simp [loopConverged, hci, hne]

theorem loopConverged_ci_zero_observed_false (ev : LoopEvidence)
    (hci : ev.requireCi = true)
    (hz : ev.ciChecksObserved = 0) :
    loopConverged ev = false := by
  simp [loopConverged, hci, hz]

theorem loopConverged_reviews_unobserved_false (ev : LoopEvidence)
    (hrev : ev.requireZeroUnresolved = true)
    (hu : ev.reviewsObserved = false) :
    loopConverged ev = false := by
  simp [loopConverged, hrev, hu]

theorem loopConverged_unresolved_reviews_false (ev : LoopEvidence)
    (hrev : ev.requireZeroUnresolved = true)
    (hu : 0 < ev.unresolvedReviews) :
    loopConverged ev = false := by
  have hne : (ev.unresolvedReviews == 0) = false := by
    cases h : ev.unresolvedReviews with
    | zero => omega
    | succ _ => rfl
  simp [loopConverged, hrev, hne]

theorem loopConverged_changes_requested_false (ev : LoopEvidence)
    (hrev : ev.requireZeroUnresolved = true)
    (hc : 0 < ev.changesRequested) :
    loopConverged ev = false := by
  have hne : (ev.changesRequested == 0) = false := by
    cases h : ev.changesRequested with
    | zero => omega
    | succ _ => rfl
  simp [loopConverged, hrev, hne]

theorem loopConverged_rate_limited_false (ev : LoopEvidence)
    (hrl : ev.rateLimited = true)
    (hna : ev.allowRateLimited = false) :
    loopConverged ev = false := by
  simp [loopConverged, hrl, hna]

theorem loopNextAction_done_iff (ev : LoopEvidence) :
    loopNextAction ev = .done ↔ loopConverged ev = true := by
  cases ev with
  | mk ct rv pe pom phm rci obs pend fail rrev robs unres chg rl arl =>
    unfold loopNextAction loopConverged
    cases ct
    · simp
    cases rv
    · simp
    cases pe
    · cases rl <;> cases arl <;> simp
    cases pom
    · simp
    cases phm
    · simp
    cases rci
    · cases rrev
      · cases rl <;> cases arl <;> simp
      · cases unres
        · cases chg
          · cases robs <;> cases rl <;> cases arl <;> simp
          · simp
        · simp
    · cases fail
      · cases rrev
        · cases pend <;> cases obs <;> cases rl <;> cases arl <;> simp
        · cases unres
          · cases chg
            · cases pend
              · cases obs
                · simp
                · cases robs <;> cases rl <;> cases arl <;> simp
              · simp
            · simp
          · simp
      · simp

end BirkinSpec
