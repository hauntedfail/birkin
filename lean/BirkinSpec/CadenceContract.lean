/-
  BirkinSpec.CadenceContract — Formally verified fail-closed live-cadence
  and silent-streak nudge invariants for Hermes Agent runtimes.

  Proves:
  1. Disabling global streaming, display streaming, interim assistant messages,
     commentary, tool progress, or long-running notifications is always rejected.
  2. A zero or out-of-bound gateway_notify_interval is rejected.
  3. The mid-turn silent-streak nudge never fires on non-interactive surfaces
     and fires if and only if both round and elapsed-second thresholds are met.
-/

namespace BirkinSpec

/-- Evaluated Hermes runtime configuration for live responsiveness. -/
structure LiveCadenceInput where
  streamingEnabled : Bool
  displayStreaming : Bool
  interimAssistantMessages : Bool
  showCommentary : Bool
  toolProgressEnabled : Bool
  longRunningNotifications : Bool
  telegramStreamingAllowed : Bool
  gatewayNotifyIntervalSec : Nat
  maxGatewayNotifyIntervalSec : Nat
  deriving DecidableEq, Repr

/-- Fail-closed admission predicate for global live-cadence defaults. -/
def liveCadenceAdmitted (c : LiveCadenceInput) : Bool :=
  c.streamingEnabled
  && c.displayStreaming
  && c.interimAssistantMessages
  && c.showCommentary
  && c.toolProgressEnabled
  && c.longRunningNotifications
  && c.telegramStreamingAllowed
  && decide (0 < c.gatewayNotifyIntervalSec)
  && decide (c.gatewayNotifyIntervalSec ≤ c.maxGatewayNotifyIntervalSec)

/-- Deterministic silent-streak nudge gate for interactive Hermes turns. -/
def silentStreakNeedsNudge
    (isInteractive : Bool)
    (silentRounds elapsedSec minRounds minElapsedSec : Nat) : Bool :=
  isInteractive
  && decide (minRounds ≤ silentRounds)
  && decide (minElapsedSec ≤ elapsedSec)

theorem liveCadenceAdmitted_streaming_false (c : LiveCadenceInput)
    (h : c.streamingEnabled = false) :
    liveCadenceAdmitted c = false := by
  simp [liveCadenceAdmitted, h]

theorem liveCadenceAdmitted_display_streaming_false (c : LiveCadenceInput)
    (h : c.displayStreaming = false) :
    liveCadenceAdmitted c = false := by
  simp [liveCadenceAdmitted, h]

theorem liveCadenceAdmitted_interim_false (c : LiveCadenceInput)
    (h : c.interimAssistantMessages = false) :
    liveCadenceAdmitted c = false := by
  simp [liveCadenceAdmitted, h]

theorem liveCadenceAdmitted_commentary_false (c : LiveCadenceInput)
    (h : c.showCommentary = false) :
    liveCadenceAdmitted c = false := by
  simp [liveCadenceAdmitted, h]

theorem liveCadenceAdmitted_tool_progress_false (c : LiveCadenceInput)
    (h : c.toolProgressEnabled = false) :
    liveCadenceAdmitted c = false := by
  simp [liveCadenceAdmitted, h]

theorem liveCadenceAdmitted_notify_zero_false (c : LiveCadenceInput)
    (h : c.gatewayNotifyIntervalSec = 0) :
    liveCadenceAdmitted c = false := by
  simp [liveCadenceAdmitted, h]

theorem liveCadenceAdmitted_notify_exceeds_max_false (c : LiveCadenceInput)
    (h : c.maxGatewayNotifyIntervalSec < c.gatewayNotifyIntervalSec) :
    liveCadenceAdmitted c = false := by
  have hnot : ¬ (c.gatewayNotifyIntervalSec ≤ c.maxGatewayNotifyIntervalSec) := Nat.not_le.mpr h
  simp [liveCadenceAdmitted, hnot]

theorem liveCadenceAdmitted_sound (c : LiveCadenceInput)
    (h : liveCadenceAdmitted c = true) :
    c.streamingEnabled = true
    ∧ c.displayStreaming = true
    ∧ c.interimAssistantMessages = true
    ∧ c.showCommentary = true
    ∧ c.toolProgressEnabled = true
    ∧ c.longRunningNotifications = true
    ∧ c.telegramStreamingAllowed = true
    ∧ 0 < c.gatewayNotifyIntervalSec
    ∧ c.gatewayNotifyIntervalSec ≤ c.maxGatewayNotifyIntervalSec := by
  unfold liveCadenceAdmitted at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  rcases h with ⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩, h8⟩, h9⟩
  exact ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9⟩

theorem silentStreakNeedsNudge_noninteractive_false
    (silentRounds elapsedSec minRounds minElapsedSec : Nat) :
    silentStreakNeedsNudge false silentRounds elapsedSec minRounds minElapsedSec = false := by
  simp [silentStreakNeedsNudge]

theorem silentStreakNeedsNudge_below_rounds_false
    (isInteractive : Bool)
    (silentRounds elapsedSec minRounds minElapsedSec : Nat)
    (h : silentRounds < minRounds) :
    silentStreakNeedsNudge isInteractive silentRounds elapsedSec minRounds minElapsedSec = false := by
  have hnot : ¬ (minRounds ≤ silentRounds) := Nat.not_le.mpr h
  simp [silentStreakNeedsNudge, hnot]

theorem silentStreakNeedsNudge_below_elapsed_false
    (isInteractive : Bool)
    (silentRounds elapsedSec minRounds minElapsedSec : Nat)
    (h : elapsedSec < minElapsedSec) :
    silentStreakNeedsNudge isInteractive silentRounds elapsedSec minRounds minElapsedSec = false := by
  have hnot : ¬ (minElapsedSec ≤ elapsedSec) := Nat.not_le.mpr h
  simp [silentStreakNeedsNudge, hnot]

theorem silentStreakNeedsNudge_triggers_iff
    (isInteractive : Bool)
    (silentRounds elapsedSec minRounds minElapsedSec : Nat) :
    silentStreakNeedsNudge isInteractive silentRounds elapsedSec minRounds minElapsedSec = true ↔
      isInteractive = true ∧ minRounds ≤ silentRounds ∧ minElapsedSec ≤ elapsedSec := by
  unfold silentStreakNeedsNudge
  simp [Bool.and_eq_true, decide_eq_true_eq, and_assoc]

end BirkinSpec
