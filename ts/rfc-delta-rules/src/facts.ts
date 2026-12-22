/**
 * The case facts the generic rows read, and how each is read off a cell's document
 * and run. A deployment's own case facts extend {@link RfcFacts} and take
 * them whole from {@link rfcFactsOf}, so a fact a new row reads reaches it
 * with no wiring of its own, and a deployment row reads the same fact there.
 */
import {
  after,
  type DocumentReading,
  type Entry,
  idsOf,
  isFinalTo,
  isRequestOf,
  isResponseTo,
  isSuccessTo,
  releaseOf
} from "@sip/delta-rules/document-reading"
import { type RunFacts, runFactsOf, TRANSACTION_TIMEOUT_US } from "@sip/delta-rules/run-facts"
import { inStatuses } from "@sip/delta-rules/shapes"
import { reasonRelayedWhole } from "@sip/delta-rules/value-forms"
import type { Classifier, DocumentFacts } from "@sip/pipeline"
import { GIVE_UP_SILENCE_US } from "@sip/pipeline/leg-facts"

type DocumentLeg = DocumentFacts.DocumentLeg

/** What the generic rows read beyond the probe. A probe joins a step set or map by its own step id. */
export interface RfcFacts {
  /**
   * By PRACK step id, the RSeq the leg's actor sent on the reliable provisional
   * that PRACK acknowledges — see {@link acknowledgedRSeqAtStep}.
   */
  readonly acknowledgedRSeqAtStep: ReadonlyMap<string, number>
  /** Steps a leg states after its release — see {@link releasedLegSteps}. */
  readonly releasedLegSteps: ReadonlySet<string>
  /**
   * Expect steps of a response whose own request the document places after the
   * BYE that releases its leg — see {@link roundsPastReleaseSteps}.
   */
  readonly roundsPastReleaseSteps: ReadonlySet<string>
  /**
   * By step id, the `100` expects answering a BYE or CANCEL the leg sent, each
   * mapped to the one final RFC 3261 owes that request in the dialog state the
   * document shows — see {@link tryingOnNonInviteSteps}.
   */
  readonly tryingOnNonInviteSteps: ReadonlyMap<string, number>
  /**
   * The {@link tryingOnNonInviteSteps} steps answering a BYE the party sent
   * after its CANCEL and before any final to its INVITE, which a 200 answers
   * as well — see {@link tryingOnEarlyByeSteps}.
   */
  readonly tryingOnEarlyByeSteps: ReadonlySet<string>
  /**
   * BYE expects on a callee's early dialog the caller both CANCELled and BYEd —
   * see {@link byeBesideCancelSteps}.
   */
  readonly byeBesideCancelSteps: ReadonlySet<string>
  /**
   * The system's finals to a BYE the party sent after its own CANCEL, on an
   * INVITE that ended non-2xx — see {@link byeAfterOwnCancelSteps}.
   */
  readonly byeAfterOwnCancelSteps: ReadonlySet<string>
  /**
   * The system's CANCEL steps on a callee's one early dialog it ended by a BYE
   * after a caller's early-dialog BYE — see {@link earlyByeRelayedAsByeSteps}.
   */
  readonly earlyByeRelayedAsByeSteps: ReadonlySet<string>
  /**
   * The 200-to-CANCEL expects (where a 200 to that CANCEL reached the leg) and
   * the CANCEL expects of a CANCEL sent past the INVITE's 2xx — see
   * {@link cancelPastAnswerSteps}.
   */
  readonly cancelPastAnswerSteps: ReadonlySet<string>
  /**
   * The caller's 487 expect where a callee's 2xx left before her CANCEL — see
   * {@link cancelCrossingAnswerSteps}.
   */
  readonly cancelCrossingAnswerSteps: ReadonlySet<string>
  /**
   * By step id, the one NOTIFY a document scripts for a REFER where the run
   * answered it with a progress NOTIFY and a later terminal one on that leg,
   * mapped to the sipfrag status the terminal NOTIFY reports — see
   * {@link referOutcomeAtStep}.
   */
  readonly referOutcomeAtStep: ReadonlyMap<string, number>
  /**
   * The system's responses but a `100` to an INVITE the leg sent, where the
   * document scripts no `100` since that INVITE — see {@link untriedInviteSteps}.
   */
  readonly untriedInviteSteps: ReadonlySet<string>
  /**
   * The opening INVITE expects of a leg dialled after the caller's CANCEL —
   * see {@link dialledAfterCancelSteps}.
   */
  readonly dialledAfterCancelSteps: ReadonlySet<string>
  /**
   * The system's finals to the BYEs of a teardown whose two BYEs cross on a
   * leg — see {@link teardownCrossAnswerSteps}.
   */
  readonly teardownCrossAnswerSteps: ReadonlySet<string>
  /**
   * The system's BYEs relaying a crossing BYE onto a leg its party released
   * before the teardown crossed on another leg of the call, each with the
   * release the run must hold — see {@link teardownCrossRelaySteps}.
   */
  readonly teardownCrossRelaySteps: ReadonlyMap<string, TeardownRelay>
  /**
   * The system's PRACK expects acknowledging a reliable provisional its party
   * sent after the system's CANCEL, the INVITE then failing — see
   * {@link prackAfterOwnCancelSteps}.
   */
  readonly prackAfterOwnCancelSteps: ReadonlySet<string>
  /**
   * The run's per-leg facts (`@sip/delta-rules` `run-facts.ts`): what each
   * leg's actor received, sent and opened with, joined to a probe by the
   * step it rides.
   */
  readonly facts: RunFacts
}

/** One PRACK the system sent on a leg, and the reliable provisional of the leg's party it acknowledges. */
interface Acknowledged {
  readonly prack: Entry
  readonly provisional: Entry
  /** The provisional's place among every reliable provisional the party sent on the leg, from 0. */
  readonly ordinal: number
}

/**
 * The system's PRACKs on `leg`, each with the provisional it acknowledges: an
 * INVITE's k-th PRACK its k-th reliable provisional, each PRACKed once and in
 * RSeq order (RFC 3262 §4). A provisional of an earlier INVITE left
 * unacknowledged takes none of a later one's.
 */
const acknowledgedOn = (leg: DocumentLeg, stepOf: DocumentReading["stepOf"]): ReadonlyArray<Acknowledged> => {
  const out: Array<Acknowledged> = []
  let outstanding: ReadonlyArray<Omit<Acknowledged, "prack">> = []
  let sent = 0
  for (const e of leg.entries) {
    const step = stepOf(e.step.id)
    if (e.bySystem && isRequestOf(e, "INVITE")) outstanding = []
    else if (!e.bySystem && step?.reliable === true && step.cseqMethod === "INVITE") {
      outstanding = [...outstanding, { provisional: e, ordinal: sent }]
      sent += 1
    } else if (e.bySystem && isRequestOf(e, "PRACK")) {
      const [first, ...rest] = outstanding
      if (first !== undefined) out.push({ prack: e, ...first })
      outstanding = rest
    }
  }
  return out
}

/**
 * `rack-cseq-stack-owned`: by the system's PRACK step, the RSeq the leg's actor
 * sent on the provisional it acknowledges ({@link acknowledgedOn}): the actor's
 * k-th RSeq in run order is the document's k-th reliable provisional's.
 */
export const acknowledgedRSeqAtStep = (
  { facts, stepOf }: DocumentReading,
  run: Classifier.RunShape
): ReadonlyMap<string, number> => {
  const out = new Map<string, number>()
  for (const leg of facts.legs.values()) {
    const sentRSeqs = (run.sent.get(leg.leg) ?? []).flatMap((r) => (r.rseq === undefined ? [] : [r.rseq]))
    for (const { prack, ordinal } of acknowledgedOn(leg, stepOf)) {
      const rseq = sentRSeqs[ordinal]
      if (rseq !== undefined) out.set(prack.step.id, rseq)
    }
  }
  return out
}

/**
 * `capability-set-relayed-past-release`: every step a leg states after its
 * release. A transaction open at the release may be answered by the releasing
 * side itself (RFC 3261 §15.1.2) or by the peer through the relay, so a
 * message there is no one message.
 */
export const releasedLegSteps = ({ facts }: DocumentReading): ReadonlySet<string> =>
  idsOf([...facts.legs.values()].flatMap((leg) => {
    const release = releaseOf(leg)
    return release === undefined ? [] : after(leg, release)
  }))

/**
 * `request-past-release-answered-481`: every system response, the BYE's own
 * left out, whose request (the party's nearest of its method before it) the
 * party sent after its leg's release: the system's own answer on a dialog
 * RFC 3261 §15.1 already ended, never a relay. A transaction the release
 * caught open is not one.
 */
export const roundsPastReleaseSteps = ({ facts }: DocumentReading): ReadonlySet<string> => {
  const out: Array<Entry> = []
  for (const leg of facts.legs.values()) {
    const release = releaseOf(leg)
    if (release === undefined) continue
    const asked = new Map<string, number>()
    for (const e of leg.entries) {
      if (!e.bySystem && e.status === undefined) asked.set(e.method, e.index)
      else if (e.bySystem && e.status !== undefined && e.method !== "" && e.method !== "BYE") {
        if (e.index > release.index && (asked.get(e.method) ?? -1) > release.index) out.push(e)
      }
    }
  }
  return idsOf(out)
}

/**
 * `trying-on-non-invite-not-reproduced`: by step, the system's `100` to a BYE
 * or CANCEL the party sent, mapped to the one final RFC 3261 owes that request
 * in the dialog state before it: 200 to a CANCEL (§9.2); to a BYE, 200 once the
 * INVITE is answered 2xx (§15.1.2), 481 once a non-2xx final or the party's
 * CANCEL ended the early dialog (§12.2.2), else 200. A step whose scripted
 * final differs is no member.
 */
export const tryingOnNonInviteSteps = (document: DocumentReading): ReadonlyMap<string, number> =>
  new Map(tryingRows(document).map((row) => [row.step, row.owed]))

/**
 * `trying-on-non-invite-not-reproduced`: the {@link tryingOnNonInviteSteps}
 * steps answering a BYE the party sent after its own CANCEL and before any
 * final to its INVITE, in the document and in the run's wire order alike
 * (`RunShape.byeAheadOfInviteFinal`). The early dialog still stood when that
 * BYE reached the system (RFC 3261 §15), so 200 is owed as much as the 481
 * that the CANCEL's 487 leaves (§12.2.2). A BYE sent after a final stays 481
 * alone.
 */
export const tryingOnEarlyByeSteps = (document: DocumentReading, run: Classifier.RunShape): ReadonlySet<string> =>
  new Set(
    tryingRows(document)
      .filter((row) => row.early && run.byeAheadOfInviteFinal.has(row.leg))
      .map((row) => row.step)
  )

/** One {@link tryingOnNonInviteSteps} member: its leg and final, and whether the document sends its BYE ahead of the INVITE's final. */
interface TryingRow {
  readonly step: string
  readonly leg: string
  readonly owed: number
  readonly early: boolean
}

const tryingRows = ({ facts }: DocumentReading): ReadonlyArray<TryingRow> => {
  const out: Array<TryingRow> = []
  for (const leg of facts.legs.values()) {
    for (const [i, e] of leg.entries.entries()) {
      const method = e.method
      if (!e.bySystem || e.status !== 100 || (method !== "BYE" && method !== "CANCEL")) continue
      const sent = leg.entries.slice(0, i).findLast((x) => !x.bySystem && isRequestOf(x, method))
      if (sent === undefined) continue
      const before = leg.entries.filter((x) => x.index < sent.index)
      const finals = before.filter((x) => isFinalTo(x, "INVITE") && !x.inDialog)
      const cancelled = before.some((x) => !x.bySystem && isRequestOf(x, "CANCEL"))
      const owed = method === "CANCEL" || finals.some((x) => x.status! < 300)
        ? 200
        : finals.length > 0 || cancelled
        ? 481
        : 200
      const later = leg.entries.slice(i + 1)
      const next = later.findIndex((x) => !x.bySystem && isRequestOf(x, method))
      const scripted = (next === -1 ? later : later.slice(0, next)).find((x) => x.bySystem && isFinalTo(x, method))
      const early = method === "BYE" && finals.length === 0 && cancelled
      if (scripted === undefined || scripted.status === owed) out.push({ step: e.step.id, leg: leg.leg, owed, early })
    }
  }
  return out
}

/**
 * `bye-not-relayed-onto-cancelled-early-dialog`: the system's BYEs on a leg
 * still early that took the system's CANCEL first, after a party on another
 * leg sent both a CANCEL and a BYE, in either order, while her INVITE had no
 * final. The CANCEL alone ends that INVITE (RFC 3261 §9.1), so a relay may
 * carry the BYE onto the early dialog or not.
 */
export const byeBesideCancelSteps = ({ facts }: DocumentReading): ReadonlySet<string> => {
  const out: Array<Entry> = []
  for (const caller of facts.legs.values()) {
    const sent = (method: string) => caller.entries.find((e) => !e.bySystem && isRequestOf(e, method))
    const cancel = sent("CANCEL")
    const bye = sent("BYE")
    if (cancel === undefined || bye === undefined) continue
    const both = Math.max(cancel.index, bye.index)
    if (caller.entries.some((e) => e.index < both && e.bySystem && isFinalTo(e, "INVITE") && !e.inDialog)) continue
    for (const leg of facts.legs.values()) {
      if (leg === caller) continue
      for (const [i, e] of leg.entries.entries()) {
        if (e.index <= both || !e.bySystem || !isRequestOf(e, "BYE")) continue
        const before = leg.entries.slice(0, i)
        const early = !before.some((x) => !x.bySystem && isSuccessTo(x, "INVITE"))
        if (early && before.some((x) => x.bySystem && isRequestOf(x, "CANCEL"))) out.push(e)
      }
    }
  }
  return idsOf(out)
}

/**
 * `bye-after-own-cancel-answered-200-or-481`: the system's final to a BYE the
 * party sent on its early dialog after its own CANCEL of that INVITE, the
 * run's wire showing all of: the CANCEL left before the BYE, on the CSeq number
 * of an INVITE the party sent with no To-tag (the dialog-creating one, RFC 3261
 * §12.1.2); no 2xx to any INVITE reached the party before the BYE left; the
 * INVITE's final reached it non-2xx; the BYE's final reached it within 64·T1.
 * The CANCEL ended the INVITE (RFC 3261 §9.1) whichever of its final and the
 * BYE the system took first.
 */
export const byeAfterOwnCancelSteps = ({ facts }: DocumentReading, run: Classifier.RunShape): ReadonlySet<string> => {
  const out: Array<Entry> = []
  for (const leg of facts.legs.values()) {
    const sent = run.sent.get(leg.leg) ?? []
    const received = run.receptions.get(leg.leg) ?? []
    for (const [i, e] of leg.entries.entries()) {
      if (!e.bySystem || !isFinalTo(e, "BYE")) continue
      const bye = leg.entries.slice(0, i).findLast((x) => !x.bySystem && isRequestOf(x, "BYE"))
      if (bye === undefined || !leg.entries.some((x) => x.index < bye.index && !x.bySystem && isRequestOf(x, "CANCEL"))) continue
      const byePlace = sent.findIndex((r) => r.step === bye.step.id && r.method === "BYE")
      const byeSent = sent[byePlace]
      if (byeSent?.atUs === undefined) continue
      const byeAt = byeSent.atUs
      const cancel = sent.slice(0, byePlace).find((r) =>
        r.method === "CANCEL" && r.cseq !== undefined &&
        sent.some((invite) => invite.method === "INVITE" && invite.cseq === r.cseq && invite.toTag === undefined)
      )
      const confirmed = received.some((r) =>
        r.cseqMethod === "INVITE" && inStatuses(r.status, "2xx") && (r.atUs === undefined || r.atUs <= byeAt)
      )
      if (cancel === undefined || confirmed) continue
      const finals = received.filter((r) => r.cseqMethod === "INVITE" && r.cseq === cancel.cseq && r.status !== undefined && r.status >= 200)
      const answer = received.find((r) => r.cseqMethod === "BYE" && r.cseq === byeSent.cseq && r.status !== undefined && r.status >= 200)
      const nonSuccess = finals.length > 0 && finals.every((r) => r.status! >= 300)
      if (nonSuccess && answer?.atUs !== undefined && answer.atUs - byeAt <= TRANSACTION_TIMEOUT_US) out.push(e)
    }
  }
  return idsOf(out)
}

/**
 * `early-dialog-bye-relayed-as-bye`: the system's CANCEL steps on a callee's
 * leg where a party on another leg BYEd its early dialog ahead of its
 * INVITE's final, in the document and on the run's wire
 * (`RunShape.byeAheadOfInviteFinal`), with no CANCEL of hers on the wire
 * before that BYE, and the callee's wire shows the system ended that INVITE
 * by a BYE instead — see {@link byeEndedEarlyDialog}.
 */
export const earlyByeRelayedAsByeSteps = ({ facts }: DocumentReading, run: Classifier.RunShape): ReadonlySet<string> => {
  const out: Array<Entry> = []
  for (const caller of facts.legs.values()) {
    const bye = caller.entries.find((e) => !e.bySystem && isRequestOf(e, "BYE"))
    if (bye === undefined || !run.byeAheadOfInviteFinal.has(caller.leg)) continue
    if (caller.entries.some((e) => e.index < bye.index && e.bySystem && isFinalTo(e, "INVITE") && !e.inDialog)) continue
    const sent = run.sent.get(caller.leg) ?? []
    const at = sent.findIndex((r) => r.step === bye.step.id && r.method === "BYE")
    if (at < 0 || sent[at]!.atUs === undefined || sent.slice(0, at).some((r) => r.method === "CANCEL")) continue
    const handed = { bye: sent[at]!, cancels: sent.slice(at + 1).filter((r) => r.method === "CANCEL") }
    for (const leg of facts.legs.values()) {
      if (leg === caller || !byeEndedEarlyDialog(run, leg.leg, handed)) continue
      out.push(...leg.entries.filter((e) => e.bySystem && isRequestOf(e, "CANCEL")))
    }
  }
  return idsOf(out)
}

/** A caller's BYE on her early dialog and the CANCELs she sent after it, as her leg's wire shows them. */
export interface CallerRelease {
  readonly bye: Classifier.Reception
  readonly cancels: ReadonlyArray<Classifier.Reception>
}

/**
 * Whether the run's actor on `leg` rang on one early dialog alone, took the
 * system's BYE on it no earlier than the caller's BYE left and before its
 * INVITE's final, sent that final within 64·T1 of the BYE, and took the
 * system's ACK of it, and for a 2xx a BYE after that ACK (RFC 3261 §15,
 * §13.2.2.4): the INVITE ended and nothing was left open. Where the caller's
 * BYE, or a CANCEL of hers sent before the callee took that BYE, states a
 * Reason, the callee's BYE carries one of them whole (RFC 3326 §2). A fork
 * that sent no provisional is invisible here and rings to its Timer C.
 */
export const byeEndedEarlyDialog = (run: Classifier.RunShape, leg: string, caller: CallerRelease): boolean => {
  const sent = run.sent.get(leg) ?? []
  const received = run.receptions.get(leg) ?? []
  const invite = received.find((r) => r.method === "INVITE")
  const tags = new Set(sent.flatMap((r) =>
    r.cseqMethod === "INVITE" && r.status !== undefined && r.status > 100 && r.status < 200 && r.toTag !== undefined ? [r.toTag] : []
  ))
  const [tag] = tags
  const bye = received.find((r) => r.method === "BYE" && r.toTag === tag && r.atUs !== undefined)
  const final = sent.find((r) => r.cseqMethod === "INVITE" && r.cseq === invite?.cseq && r.status !== undefined && r.status >= 200)
  if (invite === undefined || tags.size !== 1 || bye === undefined || final?.atUs === undefined) return false
  if (bye.atUs! < caller.bye.atUs! || !carriesHandedInReason(bye, caller)) return false
  if (final.atUs <= bye.atUs! || final.atUs - bye.atUs! > TRANSACTION_TIMEOUT_US) return false
  const ack = received.find((r) => r.method === "ACK" && r.cseq === invite.cseq && r.atUs !== undefined && r.atUs > final.atUs!)
  if (ack === undefined) return false
  return final.status! >= 300 ||
    received.some((r) => r.method === "BYE" && r.atUs !== undefined && r.atUs > ack.atUs! && r.toTag === (final.toTag ?? tag))
}

/**
 * Whether the callee's `bye` carries whole the Reason of the caller's BYE or
 * of a CANCEL of hers it could relay (one sent no later than the callee took
 * `bye`, or at a time the wire does not state); true where none of them
 * states one.
 */
const carriesHandedInReason = (bye: Classifier.Reception, caller: CallerRelease): boolean => {
  const asked = [caller.bye, ...caller.cancels.filter((r) => r.atUs === undefined || r.atUs <= bye.atUs!)]
  const handed = asked.flatMap((r) => (r.reason === undefined ? [] : [r.reason]))
  return handed.length === 0 || (bye.reason !== undefined && handed.some((items) => reasonRelayedWhole(items, bye.reason!)))
}

/**
 * `cancel-past-answer-not-relayed`: the CANCEL rounds past the
 * dialog-creating INVITE's 2xx with no re-INVITE between, which RFC 3261 §9.1
 * gives no effect: on a leg whose party CANCELs after it is answered 2xx, the
 * system's 200s to that CANCEL where the run shows a 200 to a CANCEL reaching
 * the leg (§9.2); on a leg whose party sent the 2xx, the system's CANCELs
 * after it.
 */
export const cancelPastAnswerSteps = ({ facts }: DocumentReading, run: Classifier.RunShape): ReadonlySet<string> => {
  const out: Array<Entry> = []
  for (const leg of facts.legs.values()) {
    const quiet = (from: Entry, to: Entry): boolean =>
      !leg.entries.some((e) => e.index >= from.index && e.index < to.index && isRequestOf(e, "INVITE") && e.inDialog)
    const answer = (bySystem: boolean): Entry | undefined =>
      leg.entries.find((e) => e.bySystem === bySystem && isSuccessTo(e, "INVITE") && !e.inDialog)
    const received = answer(true)
    const cancel = received && after(leg, received).find((e) => !e.bySystem && isRequestOf(e, "CANCEL"))
    const answered = (run.receptions.get(leg.leg) ?? []).some((r) => r.status === 200 && r.cseqMethod === "CANCEL")
    if (received !== undefined && cancel !== undefined && quiet(received, cancel) && answered) {
      out.push(...after(leg, cancel).filter((e) => e.bySystem && isResponseTo(e, "CANCEL") && e.status === 200))
    }
    const sent = answer(false)
    if (sent !== undefined) out.push(...after(leg, sent).filter((e) => e.bySystem && isRequestOf(e, "CANCEL") && quiet(sent, e)))
  }
  return idsOf(out)
}

/**
 * `answer-relayed-ahead-of-crossing-cancel`: the caller's 487 to her INVITE
 * where an attempt of her call (`document.attempts`) answered 2xx before her
 * CANCEL, while her INVITE had no final: the callee had answered when the
 * CANCEL left, so the 2xx is the INVITE's final (RFC 3261 §9.2) whichever
 * reaches the caller first.
 */
export const cancelCrossingAnswerSteps = ({ facts, shape }: DocumentReading): ReadonlySet<string> => {
  const cancel = facts.entries.find((e) => !e.bySystem && isRequestOf(e, "CANCEL"))
  const caller = cancel && facts.legs.get(cancel.step.leg)
  if (cancel === undefined || caller === undefined) return new Set()
  const ownLegs = new Set(shape.attempts.filter((a) => a.callerLeg === caller.leg).map((a) => a.leg))
  const callerFinal = caller.entries.find((e) => e.bySystem && isFinalTo(e, "INVITE") && !e.inDialog)?.index ?? Infinity
  const answeredFirst = facts.entries.some((e) =>
    e.index < cancel.index && e.index < callerFinal && ownLegs.has(e.step.leg) && !e.bySystem &&
    isSuccessTo(e, "INVITE") && !e.inDialog
  )
  return idsOf(answeredFirst ? after(caller, cancel).filter((e) => e.bySystem && isResponseTo(e, "INVITE") && e.status === 487 && !e.inDialog) : [])
}

/** The system's NOTIFY when it is the only one the document scripts on a leg between the party's REFER and its next. */
const singleNotifiesOf = (leg: DocumentLeg): ReadonlyArray<Entry> => {
  const refers = leg.entries.filter((e) => !e.bySystem && isRequestOf(e, "REFER"))
  return refers.flatMap((refer, n) => {
    const until = refers[n + 1]?.index ?? Infinity
    const notifies = after(leg, refer).filter((e) => e.index < until && e.bySystem && isRequestOf(e, "NOTIFY"))
    return notifies.length === 1 ? notifies : []
  })
}

/**
 * `refer-progress-notify-state`, `refer-progress-notify-report`: every REFER
 * outcome of the run as RFC 3515 §2.4.5 pairs it, by single-NOTIFY step: the
 * NOTIFY that step took states `pending` or `active` with a `100` sipfrag, and
 * the next NOTIFY on that leg states `terminated` with a final sipfrag, whose
 * status is the value.
 */
export const referOutcomeAtStep = ({ facts }: DocumentReading, run: Classifier.RunShape): ReadonlyMap<string, number> => {
  const out = new Map<string, number>()
  for (const leg of facts.legs.values()) {
    const received = run.receptions.get(leg.leg) ?? []
    for (const notify of singleNotifiesOf(leg)) {
      const progress = received.findIndex((r) => r.step === notify.step.id && r.method === "NOTIFY")
      const taken = received[progress]
      if (taken === undefined || taken.fragStatus !== 100 || !["pending", "active"].includes(taken.subscriptionState ?? "")) continue
      const terminal = received.find((r, k) => k > progress && r.method === "NOTIFY")
      if (terminal?.subscriptionState !== "terminated" || terminal.fragStatus === undefined || terminal.fragStatus < 200) continue
      out.set(notify.step.id, terminal.fragStatus)
    }
  }
  return out
}

/** Whether `r` is a NOTIFY no step of the flow claimed. */
const unclaimedNotify = (r: Classifier.Reception): boolean => r.method === "NOTIFY" && r.step === undefined

/**
 * `refer-progress-terminal-notify`: whether a NOTIFY the flow never scripted,
 * seen at `step`, is the one terminal NOTIFY of a {@link referOutcomeAtStep}
 * outcome: the leg of the outcome's step received exactly one NOTIFY no step
 * claimed after the progress NOTIFY that step took, and `step` rides that leg
 * after it. A probe no step holds sits on no leg, so it is that NOTIFY only
 * where no other leg received one no step claimed.
 */
export const referTerminalNotifyAt = ({ referOutcomeAtStep, facts }: RfcFacts, step: string): boolean => {
  const order = [...facts.legOfStep.keys()]
  const unclaimed = [...facts.run.receptions.values()].flat().filter(unclaimedNotify).length
  return [...referOutcomeAtStep.keys()].some((outcome) => {
    const leg = facts.legOfStep.get(outcome)
    const received = (leg === undefined ? undefined : facts.run.receptions.get(leg)) ?? []
    const progress = received.findIndex((r) => r.step === outcome && r.method === "NOTIFY")
    if (progress < 0 || received.slice(progress + 1).filter(unclaimedNotify).length !== 1) return false
    if (!facts.legOfStep.has(step)) return unclaimed === 1
    return facts.legOfStep.get(step) === leg && order.indexOf(step) > order.indexOf(outcome)
  })
}

/**
 * `trying-provisional-unscripted`: every system response but a `100` to an
 * INVITE the party sent, where the document scripts no `100` since that INVITE:
 * RFC 3261 §17.2.1 has the server transaction of an INVITE alone send one. The
 * window is the transaction, by position, never by CSeq number.
 */
export const untriedInviteSteps = ({ facts }: DocumentReading): ReadonlySet<string> => {
  const out: Array<Entry> = []
  for (const leg of facts.legs.values()) {
    let invite: Entry | undefined
    let tried = false
    for (const e of leg.entries) {
      if (isRequestOf(e, "INVITE")) {
        invite = e
        tried = false
      } else if (e.bySystem && isResponseTo(e, "INVITE")) {
        if (e.status === 100) tried = true
        else if (invite?.bySystem === false && !tried) out.push(e)
      }
    }
  }
  return idsOf(out)
}

/**
 * `cancelled-call-not-dialled`: the opening INVITE the system sends on an
 * attempt of the cancelling caller's call (`document.attempts`) after her
 * CANCEL and before her INVITE's final, on a leg the system then cancels or
 * releases: a call placed for an INVITE RFC 3261 §9.2 has its UAS answer 487
 * on the CANCEL.
 */
export const dialledAfterCancelSteps = ({ facts, shape }: DocumentReading): ReadonlySet<string> => {
  const cancel = facts.entries.find((e) => !e.bySystem && isRequestOf(e, "CANCEL"))
  const caller = cancel && facts.legs.get(cancel.step.leg)
  if (cancel === undefined || caller === undefined) return new Set()
  const callerFinal = (e: Entry): boolean => isFinalTo(e, "INVITE") && !e.inDialog
  if (caller.entries.some((e) => e.index < cancel.index && callerFinal(e))) return new Set()
  const final = after(caller, cancel).find((e) => e.bySystem && callerFinal(e))
  const out: Array<Entry> = []
  for (const attempt of new Set(shape.attempts.filter((a) => a.callerLeg === caller.leg).map((a) => a.leg))) {
    const leg = facts.legs.get(attempt)
    const opener = leg?.entries[0]
    if (leg === undefined || opener === undefined || opener.index <= cancel.index) continue
    if (final !== undefined && opener.index > final.index) continue
    if (!opener.bySystem || !isRequestOf(opener, "INVITE") || opener.inDialog) continue
    if (after(leg, opener).some((e) => e.bySystem && (isRequestOf(e, "CANCEL") || isRequestOf(e, "BYE")))) out.push(opener)
  }
  return idsOf(out)
}

/** The party's BYE and the system's BYE on one leg where they cross: each sent before the other's final on the leg. */
interface TeardownCross {
  readonly leg: DocumentLeg
  readonly party: Entry
  readonly system: Entry
}

/** Whether `later` leaves inside the transaction of `earlier`, 64·T1 on the document's own instants; never where one states none. */
const insideTransaction = (document: DocumentReading, earlier: Entry, later: Entry): boolean => {
  const from = document.stepOf(earlier.step.id)?.atUs
  const to = document.stepOf(later.step.id)?.atUs
  return from !== undefined && to !== undefined && to - from < GIVE_UP_SILENCE_US
}

/**
 * The teardown crossing on `leg`, where its party's first BYE and the system's
 * first BYE there cross: the later of the two leaves before the other side's
 * final to the earlier one, where the document states one, and inside the
 * earlier one's transaction (RFC 3261 §15.1.1, §15.1.2, §17.1.2.2).
 */
const crossOn = (document: DocumentReading, leg: DocumentLeg): TeardownCross | undefined => {
  const party = leg.entries.find((e) => !e.bySystem && isRequestOf(e, "BYE"))
  const system = leg.entries.find((e) => e.bySystem && isRequestOf(e, "BYE"))
  if (party === undefined || system === undefined) return undefined
  const [first, second] = party.index < system.index ? [party, system] : [system, party]
  const answer = after(leg, first).find((e) => e.bySystem !== first.bySystem && isFinalTo(e, "BYE"))
  const crossed = (answer === undefined || answer.index > second.index) && insideTransaction(document, first, second)
  return crossed ? { leg, party, system } : undefined
}

/** Whether a final to a BYE ends the dialog for its sender: a 2xx, a 481 or a 408 (RFC 3261 §15.1.1). */
const endsDialog = (final: Entry): boolean => isSuccessTo(final, "BYE") || final.status === 481 || final.status === 408

/** By leg, the other legs of the calls it is the caller leg or an attempt leg of (`document.attempts`). */
const callPeersOf = (shape: Classifier.DocumentShape): ReadonlyMap<string, ReadonlySet<string>> => {
  const calls = new Map<string, Set<string>>()
  for (const a of shape.attempts) {
    const legs = calls.get(a.call) ?? new Set<string>()
    legs.add(a.callerLeg).add(a.leg)
    calls.set(a.call, legs)
  }
  const out = new Map<string, Set<string>>()
  for (const legs of calls.values()) {
    for (const leg of legs) {
      const peers = out.get(leg) ?? new Set<string>()
      for (const other of legs) if (other !== leg) peers.add(other)
      out.set(leg, peers)
    }
  }
  return out
}

/** Every teardown crossing of the document, one per crossed leg. */
const crossingsOf = (document: DocumentReading): ReadonlyArray<TeardownCross> =>
  [...document.facts.legs.values()].flatMap((leg) => {
    const cross = crossOn(document, leg)
    return cross === undefined ? [] : [cross]
  })

/** On each crossed leg, the system's finals to the party's BYE. */
const crossedAnswersOf = (crossings: ReadonlyArray<TeardownCross>): ReadonlyArray<Entry> =>
  crossings.flatMap((cross) => after(cross.leg, cross.party).filter((e) => e.bySystem && isFinalTo(e, "BYE")))

/**
 * A peer leg of a crossing, its party's BYE and how that BYE released it,
 * where it left before the system's BYE on the crossed leg: `document` where
 * the document states a final that ends the dialog, or none (RFC 3261
 * §15.1.1); `run` where that final is the system's own answer on a crossed
 * leg, which ends the dialog only where the run answers the BYE 2xx.
 */
const releasedPeersOf = (
  document: DocumentReading,
  cross: TeardownCross,
  crossedAnswers: ReadonlySet<string>
): ReadonlyArray<ReleasedPeer> =>
  [...(callPeersOf(document.shape).get(cross.leg.leg) ?? [])].flatMap((peer): ReadonlyArray<ReleasedPeer> => {
    const leg = document.facts.legs.get(peer)
    const released = leg?.entries.find((e) => !e.bySystem && isRequestOf(e, "BYE"))
    if (leg === undefined || released === undefined || released.index > cross.system.index) return []
    const final = after(leg, released).find((e) => e.bySystem && isFinalTo(e, "BYE"))
    if (final === undefined || endsDialog(final)) return [{ leg, released, by: "document" }]
    return crossedAnswers.has(final.step.id) ? [{ leg, released, by: "run" }] : []
  })

/** A peer leg of a crossing, the party's BYE that released it, and what that release rests on. */
interface ReleasedPeer {
  readonly leg: DocumentLeg
  readonly released: Entry
  readonly by: "document" | "run"
}

/**
 * `bye-teardown-cross-answered-locally`: on a leg whose party's BYE and the
 * system's BYE cross, the system's finals to the party's BYE; on another leg
 * of the call its party released before the system's BYE on the crossed leg
 * ({@link releasedPeersOf}), the system's finals to that party's BYE. RFC 3261
 * §15.1.2 has the UAS answer each BYE 2xx itself, where a relay may carry the
 * other side's final.
 */
export const teardownCrossAnswerSteps = (document: DocumentReading): ReadonlySet<string> => {
  const crossings = crossingsOf(document)
  const crossed = crossedAnswersOf(crossings)
  const answers = idsOf(crossed)
  return idsOf([
    ...crossed,
    ...crossings.flatMap((cross) =>
      releasedPeersOf(document, cross, answers).flatMap(({ leg, released }) =>
        after(leg, released).filter((e) => e.bySystem && isFinalTo(e, "BYE"))
      )
    )
  ])
}

/** What a {@link teardownCrossRelaySteps} BYE rests on: the release of its leg, which the run must hold. */
export interface TeardownRelay {
  /** The step of the BYE the leg's party released it with. */
  readonly release: string
  /** Whether the release holds only on the run's answer to that BYE, a 2xx alone, where the document's final is the system's own answer on a crossed leg. */
  readonly onRunAnswer: boolean
  /** Every leg of the call, the released one among them. */
  readonly callLegs: ReadonlyArray<string>
}

/**
 * `bye-teardown-cross-answered-locally`: on each other leg of the call its
 * party released before the system's BYE on the crossed leg
 * ({@link releasedPeersOf}), the system's first BYE that leaves after that
 * release and after the crossing party's BYE, and before the system's final
 * to the crossing BYE: the crossing BYE relayed onto a dialog its party's own
 * BYE already ended (RFC 3261 §15), which a relay may carry or not. One BYE a
 * leg, the earliest of every crossing; a later BYE onto the leg, owed to
 * another of its dialogs, is none.
 */
export const teardownCrossRelaySteps = (document: DocumentReading): ReadonlyMap<string, TeardownRelay> => {
  const crossings = crossingsOf(document)
  const answers = idsOf(crossedAnswersOf(crossings))
  const peers = callPeersOf(document.shape)
  const earliest = new Map<string, { readonly bye: Entry; readonly relay: TeardownRelay }>()
  for (const cross of crossings) {
    const answered = after(cross.leg, cross.party).find((e) => e.bySystem && isFinalTo(e, "BYE"))?.index ?? Infinity
    const callLegs = [cross.leg.leg, ...(peers.get(cross.leg.leg) ?? [])].sort()
    for (const { leg, released, by } of releasedPeersOf(document, cross, answers)) {
      const bye = after(leg, released).find((e) => e.bySystem && isRequestOf(e, "BYE") && e.index > cross.party.index)
      const held = earliest.get(leg.leg)
      if (bye === undefined || bye.index > answered || (held !== undefined && held.bye.index <= bye.index)) continue
      earliest.set(leg.leg, { bye, relay: { release: released.step.id, onRunAnswer: by === "run", callLegs } })
    }
  }
  return new Map([...earliest.values()].map(({ bye, relay }) => [bye.step.id, relay]))
}

/**
 * `prack-skipped-after-own-cancel`: the system's PRACKs on a leg whose party's
 * acknowledged reliable provisional to the INVITE came after the system's CANCEL,
 * where the party's final to that INVITE, after the CANCEL, is a failure. The
 * CANCEL asked the UAS to end the INVITE (RFC 3261 §9.1) and the failure ends
 * every early dialog, so the stack may leave the RFC 3262 §4 PRACK out. A
 * provisional before the CANCEL, or a 2xx final, names none.
 */
export const prackAfterOwnCancelSteps = ({ facts, stepOf }: DocumentReading): ReadonlySet<string> => {
  const out: Array<Entry> = []
  for (const leg of facts.legs.values()) {
    const cancel = leg.entries.find((e) => e.bySystem && isRequestOf(e, "CANCEL"))
    const final = cancel && after(leg, cancel).find((e) => !e.bySystem && isFinalTo(e, "INVITE") && !e.inDialog)
    if (cancel === undefined || final === undefined || final.status! < 300) continue
    out.push(...acknowledgedOn(leg, stepOf).filter((a) => a.provisional.index > cancel.index).map((a) => a.prack))
  }
  return idsOf(out)
}

/** Every fact the generic rows read, off a cell's document reading and its run: a deployment spreads it into its own case facts. */
export const rfcFactsOf = (document: DocumentReading, run: Classifier.RunShape): RfcFacts => ({
  acknowledgedRSeqAtStep: acknowledgedRSeqAtStep(document, run),
  releasedLegSteps: releasedLegSteps(document),
  roundsPastReleaseSteps: roundsPastReleaseSteps(document),
  tryingOnNonInviteSteps: tryingOnNonInviteSteps(document),
  tryingOnEarlyByeSteps: tryingOnEarlyByeSteps(document, run),
  byeBesideCancelSteps: byeBesideCancelSteps(document),
  byeAfterOwnCancelSteps: byeAfterOwnCancelSteps(document, run),
  earlyByeRelayedAsByeSteps: earlyByeRelayedAsByeSteps(document, run),
  cancelPastAnswerSteps: cancelPastAnswerSteps(document, run),
  cancelCrossingAnswerSteps: cancelCrossingAnswerSteps(document),
  referOutcomeAtStep: referOutcomeAtStep(document, run),
  untriedInviteSteps: untriedInviteSteps(document),
  dialledAfterCancelSteps: dialledAfterCancelSteps(document),
  teardownCrossAnswerSteps: teardownCrossAnswerSteps(document),
  teardownCrossRelaySteps: teardownCrossRelaySteps(document),
  prackAfterOwnCancelSteps: prackAfterOwnCancelSteps(document),
  facts: runFactsOf(run, document.shape)
})
