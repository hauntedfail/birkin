/-
  BirkinSpec.DeliveryWorkflow — Formally verified global Git & Pull Request
  delivery workflow invariants.

  Proves fail-closed properties enforced across Git hooks (`pre-commit`, `pre-push`),
  Hermes runtime guards (`pre-tool`, `pre-complete`), and `birkin delivery verify`:
  1. When `prRequired` holds on a repo with history and a remote, non-merge commits
     on protected branches (`main`/`master`) are rejected.
  2. Direct pushes to protected branches are unconditionally rejected when `prRequired`
     holds, and every push requires revision-pinned verified receipts.
  3. Work completion requires a clean tree and verified receipts; when `prRequired`
     and a remote exist, completion further requires either a PR-merged HEAD or a
     pushed feature branch with an open PR matching HEAD.
-/

namespace BirkinSpec

inductive DeliveryAction where
  | commit
  | push
  | complete
  deriving DecidableEq, Repr

structure DeliveryEvidence where
  prRequired        : Bool
  isProtectedBranch : Bool
  isFeatureBranch   : Bool
  hasRemote         : Bool
  hasCommits        : Bool
  isMergeCommit     : Bool
  cleanTree         : Bool
  receiptsVerified  : Bool
  remoteHeadMatches : Bool
  prExists          : Bool
  prHeadMatches     : Bool
  mergedViaPr       : Bool
  deriving DecidableEq, Repr

def commitDeliveryAdmitted (ev : DeliveryEvidence) : Bool :=
  if !ev.prRequired || !ev.hasRemote || !ev.hasCommits || ev.isMergeCommit then
    true
  else
    !ev.isProtectedBranch && ev.isFeatureBranch

def pushDeliveryAdmitted (ev : DeliveryEvidence) : Bool :=
  ev.receiptsVerified
  && (!ev.prRequired || (!ev.isProtectedBranch && ev.isFeatureBranch))

def completeDeliveryAdmitted (ev : DeliveryEvidence) : Bool :=
  ev.cleanTree
  && ev.receiptsVerified
  && (!ev.prRequired
      || !ev.hasRemote
      || ev.mergedViaPr
      || (!ev.isProtectedBranch
          && ev.isFeatureBranch
          && ev.remoteHeadMatches
          && ev.prExists
          && ev.prHeadMatches))

def deliveryAdmitted : DeliveryAction → DeliveryEvidence → Bool
  | .commit, ev   => commitDeliveryAdmitted ev
  | .push, ev     => pushDeliveryAdmitted ev
  | .complete, ev => completeDeliveryAdmitted ev

theorem deliveryAdmitted_commit_protected_false (ev : DeliveryEvidence)
    (hpr : ev.prRequired = true)
    (hrem : ev.hasRemote = true)
    (hcom : ev.hasCommits = true)
    (hnm : ev.isMergeCommit = false)
    (hprot : ev.isProtectedBranch = true) :
    deliveryAdmitted .commit ev = false := by
  simp [deliveryAdmitted, commitDeliveryAdmitted, hpr, hrem, hcom, hnm, hprot]

theorem deliveryAdmitted_push_protected_false (ev : DeliveryEvidence)
    (hpr : ev.prRequired = true)
    (hprot : ev.isProtectedBranch = true) :
    deliveryAdmitted .push ev = false := by
  simp [deliveryAdmitted, pushDeliveryAdmitted, hpr, hprot]

theorem deliveryAdmitted_push_requires_feature_branch (ev : DeliveryEvidence)
    (hpr : ev.prRequired = true)
    (h : deliveryAdmitted .push ev = true) :
    ev.isFeatureBranch = true ∧ ev.isProtectedBranch = false := by
  unfold deliveryAdmitted pushDeliveryAdmitted at h
  simp only [hpr, Bool.not_true, Bool.false_or, Bool.and_eq_true, Bool.not_eq_true'] at h
  exact ⟨h.2.2, h.2.1⟩

theorem deliveryAdmitted_push_requires_receipts (ev : DeliveryEvidence)
    (h : deliveryAdmitted .push ev = true) :
    ev.receiptsVerified = true := by
  unfold deliveryAdmitted pushDeliveryAdmitted at h
  exact (Bool.and_eq_true _ _ |>.mp h).1

theorem deliveryAdmitted_complete_dirty_tree_false (ev : DeliveryEvidence)
    (hd : ev.cleanTree = false) :
    deliveryAdmitted .complete ev = false := by
  simp [deliveryAdmitted, completeDeliveryAdmitted, hd]

theorem deliveryAdmitted_complete_unverified_receipts_false (ev : DeliveryEvidence)
    (hr : ev.receiptsVerified = false) :
    deliveryAdmitted .complete ev = false := by
  simp [deliveryAdmitted, completeDeliveryAdmitted, hr]

theorem deliveryAdmitted_complete_direct_protected_unmerged_false (ev : DeliveryEvidence)
    (hpr : ev.prRequired = true)
    (hrem : ev.hasRemote = true)
    (hm : ev.mergedViaPr = false)
    (hprot : ev.isProtectedBranch = true) :
    deliveryAdmitted .complete ev = false := by
  simp [deliveryAdmitted, completeDeliveryAdmitted, hpr, hrem, hm, hprot]

theorem deliveryAdmitted_complete_requires_pr_when_unmerged (ev : DeliveryEvidence)
    (hpr : ev.prRequired = true)
    (hrem : ev.hasRemote = true)
    (hm : ev.mergedViaPr = false)
    (h : deliveryAdmitted .complete ev = true) :
    ev.isFeatureBranch = true
    ∧ ev.remoteHeadMatches = true
    ∧ ev.prExists = true
    ∧ ev.prHeadMatches = true := by
  unfold deliveryAdmitted completeDeliveryAdmitted at h
  simp only [hpr, hrem, hm, Bool.not_true, Bool.false_or, Bool.and_eq_true, Bool.not_eq_true'] at h
  exact ⟨h.2.1.1.1.2, h.2.1.1.2, h.2.1.2, h.2.2⟩

theorem deliveryAdmitted_complete_merged_via_pr_ok (ev : DeliveryEvidence)
    (hc : ev.cleanTree = true)
    (hr : ev.receiptsVerified = true)
    (hm : ev.mergedViaPr = true) :
    deliveryAdmitted .complete ev = true := by
  simp [deliveryAdmitted, completeDeliveryAdmitted, hc, hr, hm]

end BirkinSpec
