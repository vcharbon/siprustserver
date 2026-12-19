/**
 * The `shape` section: a message the replay adds, leaves out or answers on its
 * own where the RFC leaves it to the stack or to arrival order, or where the
 * captured side broke the clause that states it, read off the ladder's shape
 * rather than a header; and the report a REFER's NOTIFY carries where the RFC
 * lets the stack report progress first.
 */
import { substitution } from "@sip/delta-rules/families"
import { byeMayEndDialog, legRunFacts, type RunFacts } from "@sip/delta-rules/run-facts"
import { statusOf } from "@sip/delta-rules/scope"
import { autoAnswered, message, statusSubstitution, stray, substituted, TRYING_DEADLINE_MS } from "@sip/delta-rules/shapes"
import type { Classifier, Probe } from "@sip/pipeline"
import { type RfcFacts, referTerminalNotifyAt, type TeardownRelay } from "./facts.js"
import type { RfcRow } from "./row.js"

export const prackAutomaticStray: RfcRow = {
  id: "prack-automatic-stray",
  on: { kind: "shape", family: ["serviced-stray", "extra-message", "method-substitution"] },
  rfc: "RFC 3262 §4, §7.2",
  why:
    "RFC 3262 §4 obliges the stack to emit and answer PRACK; it is a stack automatic of every " +
    "replay (ADR-0024) and never part of the captured choreography. The PRACK acknowledges a reliable 1xx " +
    "the leg sent; where the flow awaited another request, that request still arrives after it.",
  shape: (s, facts) => strayPrack(s, facts.facts) || prackAheadOfAwaited(s, facts.facts)
}

/**
 * A PRACK no step claimed, as a stray: the one its leg received under the
 * stray's CSeq number, or for a stray its step names, every unclaimed PRACK of
 * that step's leg; each acknowledges a reliable provisional the leg sent.
 */
const strayPrack = (s: Probe.ShapeProbe, facts: RunFacts): boolean => {
  if (!stray(s, "PRACK")) return false
  const leg = s.stray?.leg ?? facts.legOfStep.get(s.step)
  const received = leg === undefined ? [] : facts.run.receptions.get(leg) ?? []
  const pracks = received.filter((r) => unclaimedPrack(r) && (s.stray === undefined || r.cseq === s.stray.cseq))
  return leg !== undefined && acknowledgeSentReliables(pracks, received, facts.run.sent.get(leg) ?? [])
}

/**
 * A PRACK received where the flow awaited another request, which is only
 * delayed by it: every PRACK no step claimed ahead of that request on the leg
 * acknowledges a reliable provisional the leg sent, and the awaited request
 * still arrives, claimed by the probe's step.
 */
const prackAheadOfAwaited = (s: Probe.ShapeProbe, facts: RunFacts): boolean => {
  const kind = s.shapeKind
  if (kind.shape !== "method-substitution" || kind.observed !== "PRACK") return false
  const leg = legRunFacts(facts, s.step)
  if (leg === undefined) return false
  const awaited = leg.received.findIndex((r) => r.step === s.step && r.method === kind.expected)
  const pracks = awaited < 0 ? [] : leg.received.slice(0, awaited).filter(unclaimedPrack)
  return acknowledgeSentReliables(pracks, leg.received, leg.sent)
}

const unclaimedPrack = (r: Classifier.Reception): boolean => r.step === undefined && r.method === "PRACK"

/**
 * Whether `pracks`, received on a leg whose actor received `received` and
 * sent `sent`, are some PRACKs and each acknowledges a reliable provisional of
 * that leg (RFC 3262 §4, §7.2): its RAck names the RSeq and CSeq of a reliable
 * provisional to the INVITE the actor sent before it on its To-tag, and no PRACK
 * a step claimed before it acknowledged that provisional.
 */
const acknowledgeSentReliables = (
  pracks: ReadonlyArray<Classifier.Reception>,
  received: ReadonlyArray<Classifier.Reception>,
  sent: ReadonlyArray<Classifier.Reception>
): boolean =>
  pracks.length > 0 && pracks.every((prack) => {
    const rack = prack.rack
    const at = prack.atUs
    if (rack === undefined || rack.method !== "INVITE" || at === undefined || prack.toTag === undefined) return false
    const provisional = sent.some((r) =>
      r.cseqMethod === "INVITE" && r.cseq === rack.cseq && r.rseq === rack.rseq && r.toTag === prack.toTag &&
      r.atUs !== undefined && r.atUs < at
    )
    const acknowledged = received.slice(0, received.indexOf(prack)).some((r) =>
      r.step !== undefined && r.method === "PRACK" && r.toTag === prack.toTag && r.rack?.rseq === rack.rseq &&
      r.rack.cseq === rack.cseq && r.rack.method === rack.method
    )
    return provisional && !acknowledged
  })

export const byeTeardownCrossStray: RfcRow = {
  id: "bye-teardown-cross-stray",
  on: { kind: "shape", family: ["serviced-stray"] },
  rfc: "RFC 3261 §15, §15.1.2",
  why:
    "The relayed teardown BYE reaches an endpoint whose script never expected it and is " +
    "auto-answered 200 (RFC 3261 §15.1.2): both ends released at once, or the capture missed the " +
    "datagram. Only where §15 lets its sender BYE; one on the early dialog of the INVITE it owes a final stays visible.",
  shape: (s, facts) => autoAnswered(s, "BYE") && byeMayEndDialog(facts.facts, s)
}

export const ackCopyRelayedOnce: RfcRow = {
  id: "ack-copy-relayed-once",
  on: { kind: "shape", family: ["repeated-request"] },
  rfc: "RFC 3261 §13.2.2.4, §17.1.1.3",
  why:
    "One extra copy of an ACK the leg already received: the caller ACKs each 2xx copy it receives " +
    "(RFC 3261 §13.2.2.4) and a 2xx ACK has no transaction to absorb a repeat, so the relay may " +
    "carry it on. A second extra copy stays visible.",
  shape: (s) => s.shapeKind.shape === "repeated-request" && s.shapeKind.method === "ACK" && s.shapeKind.copies === 1
}

export const referProgressTerminalNotify: RfcRow = {
  id: "refer-progress-terminal-notify",
  on: { kind: "shape", family: ["serviced-stray", "extra-message", "method-substitution"] },
  gate: "referOutcomeAtStep",
  rfc: "RFC 3515 §2.4.4, §2.4.5",
  why:
    "The terminal NOTIFY of a REFER whose scripted NOTIFY the stack answered with `100` first " +
    "(RFC 3515 §2.4.5): the outcome rides a second NOTIFY the script never expected. One, on " +
    "that NOTIFY's leg after it; a NOTIFY anywhere else, or a second one, stays visible.",
  shape: (s, facts) => {
    const kind = s.shapeKind
    const notify = stray(s, "NOTIFY") || (kind.shape === "method-substitution" && kind.observed === "NOTIFY")
    return notify && referTerminalNotifyAt(facts, s.step)
  }
}

export const tryingOnNonInviteNotReproduced: RfcRow = {
  id: "trying-on-non-invite-not-reproduced",
  on: { kind: "shape", family: ["status-substitution"], scope: ["BYE", "CANCEL"] },
  gate: "tryingOnNonInviteSteps",
  rfc: "RFC 3261 §9.2, §15.1.2, §17.2.2",
  why:
    "A final for the capture's 100 to a BYE or CANCEL: RFC 3261 §17.2.2 leaves the 100 to the " +
    "stack and owes the final the document's dialog state owes (§9.2, §15.1.2, §12.2.2); 200 or " +
    "481 to a BYE sent after the CANCEL and before any INVITE final (§15).",
  shape: (s, facts) => {
    const sub = statusSubstitution(s)
    const nonInvite = statusOf(s.scope, "BYE") !== undefined || statusOf(s.scope, "CANCEL") !== undefined
    if (sub?.captured !== 100 || !nonInvite) return false
    const owed = facts.tryingOnNonInviteSteps.get(s.step)
    return owed === sub.observed ||
      (owed !== undefined && sub.observed === 200 && facts.tryingOnEarlyByeSteps.has(s.step))
  }
}

export const byeNotRelayedOntoCancelledEarlyDialog: RfcRow = {
  id: "bye-not-relayed-onto-cancelled-early-dialog",
  on: { kind: "shape", family: ["missing-message"] },
  gate: "byeBesideCancelSteps",
  rfc: "RFC 3261 §9.1, §15",
  why:
    "The BYE missing on a callee's early dialog the caller both CANCELled and BYEd: the CANCEL " +
    "alone ends the INVITE (RFC 3261 §9.1), so carrying the BYE onto the early dialog is left " +
    "to the stack. Gated on the document; a BYE missing on an answered dialog stays visible.",
  shape: (s, facts) => message(s, "missing-message", "BYE") && facts.byeBesideCancelSteps.has(s.step)
}

export const byeAfterOwnCancelAnswered200Or481: RfcRow = substitution<RfcFacts>({
  id: "bye-after-own-cancel-answered-200-or-481",
  gate: "byeAfterOwnCancelSteps",
  rfc: "RFC 3261 §9.1, §12.2.2, §15",
  why:
    "A BYE the party sent on its early dialog after CANCELling its dialog-creating INVITE, which " +
    "ended non-2xx, no 2xx before: 481 where the final ended that dialog (RFC 3261 §12.2.2), 200 " +
    "where the BYE came first (§15). Only 200 and 481, within 64·T1; a 487 or 5xx stays visible."
}, { captured: [200, 481], observed: [200, 481], cseq: "BYE", at: "response" })

export const earlyDialogByeRelayedAsBye: RfcRow = {
  id: "early-dialog-bye-relayed-as-bye",
  on: { kind: "shape", family: ["method-substitution", "missing-message"] },
  gate: "earlyByeRelayedAsByeSteps",
  rfc: "RFC 3261 §9.1, §15",
  why:
    "A caller's early BYE, no CANCEL of hers before it, ended toward the callee's one early dialog " +
    "by a later BYE with her Reason whole, not a CANCEL (RFC 3261 §9.1, §15); its final within " +
    "64·T1 ACKed, a 2xx BYE'd. A fork that sent no 1xx is unseen and rings to Timer C: a residual.",
  shape: (s, facts) => {
    const kind = s.shapeKind
    const instead = kind.shape === "method-substitution" && kind.expected === "CANCEL" && ["BYE", "ACK"].includes(kind.observed)
    return facts.earlyByeRelayedAsByeSteps.has(s.step) && (instead || message(s, "missing-message", "CANCEL"))
  }
}

export const cancelledCallNotDialled: RfcRow = {
  id: "cancelled-call-not-dialled",
  on: { kind: "shape", family: ["missing-message"] },
  gate: "dialledAfterCancelSteps",
  rfc: "RFC 3261 §9.2",
  why:
    "The opening INVITE missing on a leg the capture dialled after the caller had CANCELled: RFC " +
    "3261 §9.2 has the UAS answer the CANCELled INVITE 487, where the captured side placed the " +
    "call first, and the replay dials nobody for it.",
  shape: (s, facts) => message(s, "missing-message", "INVITE") && facts.dialledAfterCancelSteps.has(s.step)
}

export const cancelPastAnswerNotRelayed: RfcRow = {
  id: "cancel-past-answer-not-relayed",
  on: { kind: "shape", family: ["missing-message", "method-substitution"] },
  gate: "cancelPastAnswerSteps",
  rfc: "RFC 3261 §9.1",
  why:
    "The CANCEL the capture relayed to a callee that had already answered 2xx, missing in the " +
    "replay: a CANCEL has no effect on a request that has its final (RFC 3261 §9.1), so " +
    "relaying it is left to the stack, and the callee's next message is the ACK or BYE.",
  shape: (s, facts) => {
    const kind = s.shapeKind
    const substitutedForCancel = kind.shape === "method-substitution" && kind.expected === "CANCEL" &&
      ["ACK", "BYE"].includes(kind.observed)
    return facts.cancelPastAnswerSteps.has(s.step) && (message(s, "missing-message", "CANCEL") || substitutedForCancel)
  }
}

export const prackSkippedAfterOwnCancel: RfcRow = {
  id: "prack-skipped-after-own-cancel",
  on: { kind: "shape", family: ["missing-message", "method-substitution"] },
  gate: "prackAfterOwnCancelSteps",
  rfc: "RFC 3262 §4, RFC 3261 §9.1",
  why:
    "The PRACK the capture sent for a reliable provisional that came after its own CANCEL, the " +
    "INVITE then failing: the CANCEL asked the UAS to end the INVITE (RFC 3261 §9.1), so the " +
    "replay may leave the RFC 3262 §4 PRACK out and ACK the failure. A provisional before the " +
    "CANCEL, or a 2xx, stays visible.",
  shape: (s, facts) => {
    const kind = s.shapeKind
    const acked = kind.shape === "method-substitution" && kind.expected === "PRACK" && kind.observed === "ACK"
    return facts.prackAfterOwnCancelSteps.has(s.step) && (message(s, "missing-message", "PRACK") || acked)
  }
}

export const answerRelayedAheadOfCrossingCancel: RfcRow = substitution<RfcFacts>({
  id: "answer-relayed-ahead-of-crossing-cancel",
  gate: "cancelCrossingAnswerSteps",
  rfc: "RFC 3261 §9.1, §9.2",
  why:
    "A 2xx where the capture answered the caller 487: the callee's 2xx left before her CANCEL " +
    "and is the INVITE's final (RFC 3261 §9.2), so which reaches her first is arrival order at " +
    "the relay. Exactly 487 to 2xx; the reverse order stays visible."
}, { captured: 487, observed: "2xx", at: "initial-invite" })

export const referProgressNotifyReport: RfcRow = {
  id: "refer-progress-notify-report",
  on: { kind: "body" },
  gate: "referOutcomeAtStep",
  rfc: "RFC 3515 §2.4.4, §2.4.5",
  why:
    "The sipfrag of the one NOTIFY the document scripts for a REFER: RFC 3515 §2.4.5 leaves the " +
    "stack free to report `100` first and the capture's outcome in a later terminal NOTIFY, " +
    "which the run shows on that leg. Another outcome stays visible.",
  body: (b, facts) => {
    const outcome = facts.referOutcomeAtStep.get(b.step)
    if (b.mediaType !== "message/sipfrag" || outcome === undefined) return false
    const status = (side: ReadonlyArray<string>): number | undefined => {
      const m = /^SIP\/2\.0\s+(\d{3})/.exec((side[0] ?? "").trim())
      return m === null ? undefined : Number(m[1])
    }
    return status(b.captured) === outcome && status(b.replayed) === 100
  }
}

export const tryingProvisionalUnscripted: RfcRow = {
  id: "trying-provisional-unscripted",
  on: { kind: "shape", family: ["status-substitution"], scope: ["INVITE"] },
  gate: "untriedInviteSteps",
  rfc: "RFC 3261 §17.2.1",
  why:
    "The replay's own 100 Trying where the document scripts none for an INVITE the party sent: " +
    "RFC 3261 §17.2.1 has the server transaction send one unless its TU answers within 200 ms, so " +
    "the captured side's omission is no evidence. Bounded to the transaction's own gap.",
  shape: (s, facts) => {
    const captured = statusSubstitution(s)?.captured
    return captured !== undefined && captured > 100 && facts.untriedInviteSteps.has(s.step) &&
      substituted(s, { observed: 100, cseq: "INVITE", at: "response" })
  }
}

export const tryingOmittedBeforeFinal: RfcRow = {
  id: "trying-omitted-before-final",
  on: { kind: "shape", family: ["trying-omitted"], scope: ["INVITE"] },
  rfc: "RFC 3261 §17.2.1",
  why:
    "The scripted 100 Trying the replay left out because its final went within 200 ms of the " +
    "INVITE: RFC 3261 §17.2.1 owes a 100 only past that. A later final with no 100 before it " +
    "stays visible.",
  shape: (s) =>
    s.shapeKind.shape === "trying-omitted" && s.shapeKind.afterMs <= TRYING_DEADLINE_MS &&
    statusOf(s.scope, "INVITE") !== undefined
}

/** A 200 to a BYE where the capture's side was answered a non-2xx final: the system answered the BYE itself. */
const answeredItself = (s: Probe.ShapeProbe): boolean => {
  const sub = statusSubstitution(s)
  return sub !== undefined && sub.observed === 200 && (sub.captured ?? 0) >= 300 && statusOf(s.scope, "BYE") !== undefined
}

/** The finals to a BYE the leg `leg` received in the run. */
const byeFinalsOn = (facts: RfcFacts, leg: string): ReadonlyArray<Classifier.Reception> =>
  (facts.facts.run.receptions.get(leg) ?? []).filter((r) => r.cseqMethod === "BYE" && (r.status ?? 0) >= 200)

/**
 * Whether the leg `leg` received a 200 to a BYE no step claimed, under CSeq
 * `cseq` where stated, and no step of the leg took a final to that BYE: the
 * BYE's one answer (RFC 3261 §17.2.2).
 */
const soleUnclaimedByeAnswer = (facts: RfcFacts, leg: string | undefined, cseq?: number): boolean => {
  if (leg === undefined) return false
  const finals = byeFinalsOn(facts, leg)
  return finals.some((r) =>
    r.step === undefined && r.status === 200 && (cseq === undefined || r.cseq === cseq) &&
    !finals.some((other) => other.step !== undefined && other.cseq === r.cseq)
  )
}

/**
 * Whether the run answered the BYE `bye` on the leg `leg` with 2xx finals
 * alone, one or more: the answer that ends its dialog (RFC 3261 §15.1.1).
 */
const answered2xxAlone = (facts: RfcFacts, leg: string, bye: Classifier.Reception): boolean => {
  const finals = byeFinalsOn(facts, leg).filter((r) => r.cseq === bye.cseq)
  return bye.cseq !== undefined && finals.length > 0 && finals.every((r) => r.status! < 300)
}

/**
 * Whether the run holds the release `relay` names: the leg's party sent its
 * BYE before any other party of the call sent one, on the run's one clock, so
 * the leg was released when the system handled the call's first BYE and no BYE
 * onto it was owed (RFC 3261 §15.1.2); and, where the release rests on the
 * run's answer, the run answered that BYE 2xx alone. A BYE of the call with no
 * instant, or one at the same instant, holds no release.
 */
const releasedInRun = (facts: RfcFacts, relay: TeardownRelay): boolean => {
  const { run, legOfStep } = facts.facts
  const leg = legOfStep.get(relay.release)
  const bye = leg === undefined ? undefined : (run.sent.get(leg) ?? []).find((r) => r.step === relay.release && r.method === "BYE")
  if (leg === undefined || bye?.atUs === undefined) return false
  const at = bye.atUs
  const others = relay.callLegs.flatMap((l) => (run.sent.get(l) ?? []).filter((r) => r.method === "BYE" && r !== bye))
  if (!others.every((r) => r.atUs !== undefined && r.atUs > at)) return false
  return !relay.onRunAnswer || answered2xxAlone(facts, leg, bye)
}

/** The legs a {@link RfcFacts.teardownCrossAnswerSteps} step rides. */
const crossAnswerLegs = (facts: RfcFacts): ReadonlySet<string> =>
  new Set([...facts.teardownCrossAnswerSteps].flatMap((step) => facts.facts.legOfStep.get(step) ?? []))

export const byeTeardownCrossAnsweredLocally: RfcRow = {
  id: "bye-teardown-cross-answered-locally",
  on: { kind: "shape", family: ["status-substitution", "missing-message", "extra-message"], scope: ["BYE"] },
  gate: "teardownCrossAnswerSteps",
  rfc: "RFC 3261 §15, §15.1.2",
  why:
    "Two BYEs crossed on a leg in one transaction: the replay answers each 200 itself (RFC 3261 §15.1.2), " +
    "sends none onto a leg whose party sent the call's first BYE (§15.1.1), where the capture relayed the " +
    "crossing BYE and both answers. A BYE answered twice or non-2xx, or lost elsewhere, stays visible.",
  shape: (s, facts) => {
    const kind = s.shapeKind
    const relay = facts.teardownCrossRelaySteps.get(s.step)
    if (relay !== undefined) return message(s, "missing-message", "BYE") && releasedInRun(facts, relay)
    if (facts.teardownCrossAnswerSteps.has(s.step)) {
      return answeredItself(s) ||
        (kind.shape === "missing-message" && /^\d{3}-to-BYE$/.test(kind.method) &&
          soleUnclaimedByeAnswer(facts, facts.facts.legOfStep.get(s.step)))
    }
    return s.step === "" && s.stray !== undefined && message(s, "extra-message", "200") &&
      crossAnswerLegs(facts).has(s.stray.leg) && soleUnclaimedByeAnswer(facts, s.stray.leg, s.stray.cseq)
  }
}

export const requestPastReleaseAnswered481: RfcRow = substitution<RfcFacts>({
  id: "request-past-release-answered-481",
  gate: "roundsPastReleaseSteps",
  rfc: "RFC 3261 §12.2.2, §15.1.1, §15.1.2",
  why:
    "A round the peer opens after its leg's BYE, answered 481: a dialog ends when a BYE is " +
    "sent or received (RFC 3261 §15.1), and §12.2.2 has the stack answer a request matching " +
    "none 481, whatever the capture answered. Exactly 481, past the release."
}, { observed: 481, at: "response" })
