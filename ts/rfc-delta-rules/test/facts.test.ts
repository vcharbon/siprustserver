/**
 * The facts the generic rows read, each off a document (and a run where it
 * reads one): what it names, and the neighbouring ladder it leaves out.
 */
import { documentReadingOf } from "@sip/delta-rules/document-reading"
import type { Classifier } from "@sip/pipeline"
import { describe, expect, it } from "vitest"
import {
  acknowledgedRSeqAtStep,
  byeAfterOwnCancelSteps,
  byeBesideCancelSteps,
  cancelCrossingAnswerSteps,
  cancelPastAnswerSteps,
  dialledAfterCancelSteps,
  earlyByeRelayedAsByeSteps,
  referOutcomeAtStep,
  releasedLegSteps,
  rfcFactsOf,
  roundsPastReleaseSteps,
  tryingOnEarlyByeSteps,
  tryingOnNonInviteSteps,
  untriedInviteSteps
} from "../src/facts.js"
import { NO_FACTS } from "./fixtures.js"

const step = (id: string, leg: string, op: "send" | "expect", over: Partial<Classifier.DocumentStep>): Classifier.DocumentStep =>
  ({ id, leg, op, auto: false, optional: false, inDialog: false, ...over })

const documentOf = (
  steps: ReadonlyArray<Classifier.DocumentStep>,
  attempts: ReadonlyArray<Classifier.DocumentAttempt> = []
): Classifier.DocumentShape => ({ unackedFinals: [], calls: 1, steps, attempts })

const read = (steps: ReadonlyArray<Classifier.DocumentStep>, attempts: ReadonlyArray<Classifier.DocumentAttempt> = []) =>
  documentReadingOf(documentOf(steps, attempts))

const runOf = (over: Partial<Classifier.RunShape> = {}): Classifier.RunShape => ({
  messages: 10,
  legs: 2,
  legsTornDownBySystem: 0,
  openers: new Map(),
  receptions: new Map(),
  sent: new Map(),
  byeAheadOfInviteFinal: new Set(),
  ...over
})

/** A run whose actor sent, by leg, a reliable 183 under each RSeq given, in that order, with a 100 Trying ahead. */
const runSending = (rseqs: ReadonlyArray<readonly [string, ReadonlyArray<number>]>): Classifier.RunShape =>
  runOf({
    sent: new Map(rseqs.map(([leg, numbers]) => [leg, [
      { status: 100, cseqMethod: "INVITE", cseq: 1 },
      ...numbers.map((rseq) => ({ status: 183, cseqMethod: "INVITE", cseq: 1, rseq }))
    ]]))
  })

const receiving = (received: Record<string, ReadonlyArray<Classifier.Reception>>): Classifier.RunShape =>
  runOf({ receptions: new Map(Object.entries(received)) })

/** The caller's INVITE ringing on one early dialog of the callee. */
const ringing = [
  step("s1", "A", "send", { method: "INVITE" }),
  step("s3", "B", "expect", { method: "INVITE" }),
  step("s5", "B", "send", { status: 183, cseqMethod: "INVITE" }),
  step("s6", "A", "expect", { status: 183, cseqMethod: "INVITE" })
]

/** The caller's INVITE answered 2xx by the callee. */
const answered = [
  step("s1", "A", "send", { method: "INVITE" }),
  step("s3", "B", "expect", { method: "INVITE" }),
  step("s5", "B", "send", { status: 200, cseqMethod: "INVITE" }),
  step("s6", "A", "expect", { status: 200, cseqMethod: "INVITE" })
]

describe("the RSeq a PRACK acknowledges (RFC 3262 §7.2)", () => {
  it("pairs each of the system's PRACKs with the actor's RSeq of the reliable provisional before it, by position", () => {
    const steps = [
      step("s5", "B", "send", { status: 183, cseqMethod: "INVITE", reliable: true }),
      step("s7", "B", "expect", { method: "PRACK" }),
      step("s8", "B", "send", { status: 180, cseqMethod: "INVITE" }),
      step("s9", "B", "send", { status: 183, cseqMethod: "INVITE", reliable: true }),
      step("s10", "B", "expect", { method: "PRACK" }),
      step("s11", "A", "expect", { method: "PRACK" })
    ]
    expect([...acknowledgedRSeqAtStep(read(steps), runSending([["B", [4711, 4712]]]))]).toEqual([["s7", 4711], ["s10", 4712]])
  })

  it("counts a reliable provisional, not the INVITE that asked for reliability", () => {
    const steps = [
      step("s1", "A", "send", { method: "INVITE", reliable: true, sdp: true }),
      step("s2", "A", "send", { status: 183, cseqMethod: "INVITE", reliable: true }),
      step("s3", "A", "expect", { method: "PRACK", inDialog: true })
    ]
    expect([...acknowledgedRSeqAtStep(read(steps), runSending([["A", [7, 8]]]))]).toEqual([["s3", 7]])
  })

  it("leaves out a PRACK whose provisional the run never sent", () => {
    const steps = [
      step("s2", "A", "send", { status: 183, cseqMethod: "INVITE", reliable: true }),
      step("s3", "A", "expect", { method: "PRACK", inDialog: true })
    ]
    expect([...acknowledgedRSeqAtStep(read(steps), runSending([]))]).toEqual([])
  })
})

describe("every fact, taken whole from rfcFactsOf", () => {
  it("states each fact the rows read, the one a deployment's case facts spread", () => {
    const steps = [
      step("s2", "A", "send", { status: 183, cseqMethod: "INVITE", reliable: true }),
      step("s3", "A", "expect", { method: "PRACK", inDialog: true })
    ]
    const facts = rfcFactsOf(read(steps), runSending([["A", [7]]]))
    expect(Object.keys(facts).sort()).toEqual(Object.keys(NO_FACTS).sort())
    expect([...facts.acknowledgedRSeqAtStep]).toEqual([["s3", 7]])
  })
})

describe("a leg's release and the rounds past it (RFC 3261 §15.1, §12.2.2)", () => {
  const legA = [
    step("s19", "A", "send", { method: "NOTIFY", inDialog: true }),
    step("s23", "A", "expect", { status: 200, cseqMethod: "NOTIFY", inDialog: true }),
    step("s25", "A", "expect", { method: "BYE", inDialog: true }),
    step("s26", "A", "send", { status: 200, cseqMethod: "BYE", inDialog: true }),
    step("s27", "A", "send", { method: "NOTIFY", inDialog: true }),
    step("s28", "A", "expect", { status: 501, cseqMethod: "NOTIFY", inDialog: true })
  ]
  const caughtOpen = [
    step("s17", "A", "send", { method: "NOTIFY", inDialog: true }),
    step("s18", "A", "send", { method: "BYE", inDialog: true }),
    step("s20", "A", "expect", { status: 200, cseqMethod: "NOTIFY", inDialog: true }),
    step("s21", "A", "expect", { status: 200, cseqMethod: "BYE", inDialog: true })
  ]

  it("names every step after the release, not the release itself, and nothing on a leg with no BYE", () => {
    expect([...releasedLegSteps(read(legA))]).toEqual(["s26", "s27", "s28"])
    expect([...releasedLegSteps(read(caughtOpen))]).toEqual(["s20", "s21"])
    expect([...releasedLegSteps(read(caughtOpen.filter((s) => s.id !== "s18")))]).toEqual([])
  })

  it("names the answer to a request sent after the release, never a transaction the release caught open", () => {
    expect([...roundsPastReleaseSteps(read(legA))]).toEqual(["s28"])
    expect([...roundsPastReleaseSteps(read(caughtOpen))]).toEqual([])
  })

  it("leaves out the BYE family: a second BYE past the release is the teardown glare's", () => {
    const twice = [
      step("s10", "B", "expect", { method: "BYE", inDialog: true }),
      step("s11", "B", "send", { status: 200, cseqMethod: "BYE", inDialog: true }),
      step("s12", "B", "send", { method: "BYE", inDialog: true }),
      step("s13", "B", "expect", { status: 481, cseqMethod: "BYE", inDialog: true })
    ]
    expect([...roundsPastReleaseSteps(read(twice))]).toEqual([])
  })
})

describe("a 100 to a BYE or CANCEL (RFC 3261 §9.2, §15.1.2, §12.2.2)", () => {
  const byeAfterCancel = [
    ...ringing,
    step("s11", "A", "send", { method: "CANCEL" }),
    step("s12", "A", "send", { method: "BYE" }),
    step("s13", "A", "expect", { status: 200, cseqMethod: "CANCEL" }),
    step("s14", "A", "expect", { status: 487, cseqMethod: "INVITE" }),
    step("s22", "A", "expect", { status: 100, cseqMethod: "BYE", auto: true }),
    step("s23", "A", "expect", { status: 481, cseqMethod: "BYE" })
  ]

  it("maps each 100 to the final the dialog state owes the request", () => {
    expect([...tryingOnNonInviteSteps(read(byeAfterCancel))]).toEqual([["s22", 481]])
    const byeOnPending = [...ringing, step("s12", "A", "send", { method: "BYE" }), step("s22", "A", "expect", { status: 100, cseqMethod: "BYE", auto: true })]
    expect([...tryingOnNonInviteSteps(read(byeOnPending))]).toEqual([["s22", 200]])
    const cancelAnswered = [...ringing, step("s11", "A", "send", { method: "CANCEL" }), step("s12", "A", "expect", { status: 100, cseqMethod: "CANCEL", auto: true })]
    expect([...tryingOnNonInviteSteps(read(cancelAnswered))]).toEqual([["s12", 200]])
  })

  /** The run where the caller's BYE left before the INVITE's final reached her. */
  const byeFirst = runOf({ byeAheadOfInviteFinal: new Set(["A"]) })

  it("names the BYE sent after the CANCEL and before any INVITE final as one a 200 answers too", () => {
    expect([...tryingOnEarlyByeSteps(read(byeAfterCancel), byeFirst)]).toEqual(["s22"])
    const byeAfterFinal = [
      ...ringing,
      step("s11", "A", "send", { method: "CANCEL" }),
      step("s13", "A", "expect", { status: 200, cseqMethod: "CANCEL" }),
      step("s14", "A", "expect", { status: 487, cseqMethod: "INVITE" }),
      step("s15", "A", "send", { method: "BYE" }),
      step("s22", "A", "expect", { status: 100, cseqMethod: "BYE", auto: true })
    ]
    expect([...tryingOnNonInviteSteps(read(byeAfterFinal))]).toEqual([["s22", 481]])
    expect(tryingOnEarlyByeSteps(read(byeAfterFinal), byeFirst).size).toBe(0)
  })

  it("names no such BYE where the run's final reached the caller before her BYE left", () => {
    expect(tryingOnEarlyByeSteps(read(byeAfterCancel), runOf()).size).toBe(0)
  })

  it("names no step whose scripted final differs from the owed one, nor a 100 to the INVITE", () => {
    const disagreeing = byeAfterCancel.map((s) => (s.id === "s23" ? { ...s, status: 200 } : s))
    expect(tryingOnNonInviteSteps(read(disagreeing)).size).toBe(0)
    expect(tryingOnNonInviteSteps(read([...ringing, step("s2", "A", "expect", { status: 100, cseqMethod: "INVITE", auto: true })])).size).toBe(0)
  })
})

describe("a caller's CANCEL and BYE on an early dialog (RFC 3261 §9.1)", () => {
  const tail = [
    step("s15", "B", "expect", { method: "CANCEL" }),
    step("s16", "B", "expect", { method: "BYE", inDialog: true }),
    step("s18", "B", "send", { status: 200, cseqMethod: "CANCEL" }),
    step("s19", "B", "send", { status: 200, cseqMethod: "BYE" }),
    step("s20", "B", "send", { status: 487, cseqMethod: "INVITE" })
  ]

  it("names the callee's BYE where the caller sent both, in either order", () => {
    const cancelThenBye = [...ringing, step("s11", "A", "send", { method: "CANCEL" }), step("s12", "A", "send", { method: "BYE", inDialog: true }), ...tail]
    const byeThenCancel = [...ringing, step("s11", "A", "send", { method: "BYE", inDialog: true }), step("s12", "A", "send", { method: "CANCEL" }), ...tail]
    expect([...byeBesideCancelSteps(read(cancelThenBye))]).toEqual(["s16"])
    expect([...byeBesideCancelSteps(read(byeThenCancel))]).toEqual(["s16"])
  })

  it("names nothing on a dialog the callee answered, or where the caller only BYEs", () => {
    const confirmed = [
      ...ringing,
      step("s9", "B", "send", { status: 200, cseqMethod: "INVITE" }),
      step("s11", "A", "send", { method: "CANCEL" }),
      step("s12", "A", "send", { method: "BYE", inDialog: true }),
      ...tail
    ]
    const byeOnly = [...ringing, step("s12", "A", "send", { method: "BYE", inDialog: true }), tail[1]!]
    expect(byeBesideCancelSteps(read(confirmed)).size).toBe(0)
    expect(byeBesideCancelSteps(read(byeOnly)).size).toBe(0)
  })
})

describe("a party's BYE after its own CANCEL of an INVITE ended non-2xx (RFC 3261 §9.1, §15)", () => {
  const ladder = [
    ...ringing,
    step("s11", "A", "send", { method: "CANCEL" }),
    step("s13", "A", "expect", { status: 487, cseqMethod: "INVITE" }),
    step("s15", "A", "send", { method: "BYE", inDialog: true }),
    step("s16", "A", "expect", { status: 481, cseqMethod: "BYE", inDialog: true })
  ]
  /**
   * The caller's wire: her INVITE (with To-tag `inviteTag` where set), CANCEL
   * at 10 s on CSeq 1 (`cancelCSeq`), the INVITE's `final`, her BYE at
   * 10.004 s answered `answerAfterUs` later; a 200 to an INVITE at 5 s where
   * `answeredBefore`.
   */
  const wire = (o: {
    readonly final?: number
    readonly cancelCSeq?: number
    readonly answerAfterUs?: number
    readonly cancelAtUs?: number
    readonly inviteTag?: string
    readonly answeredBefore?: boolean
  } = {}) =>
    runOf({
      sent: new Map([["A", [
        { step: "s1", method: "INVITE", cseqMethod: "INVITE", cseq: 1, atUs: 0, ...(o.inviteTag === undefined ? {} : { toTag: o.inviteTag }) },
        { step: "s11", method: "CANCEL", cseqMethod: "CANCEL", cseq: o.cancelCSeq ?? 1, atUs: o.cancelAtUs ?? 10_000_000 },
        { step: "s15", method: "BYE", cseqMethod: "BYE", cseq: 2, atUs: 10_004_000 }
      ]]]),
      receptions: new Map([["A", [
        ...(o.answeredBefore === true ? [{ status: 200, cseqMethod: "INVITE", cseq: 0, toTag: "t0", atUs: 5_000_000 }] : []),
        { step: "s13", status: o.final ?? 487, cseqMethod: "INVITE", cseq: 1, atUs: 10_002_000 },
        { step: "s16", status: 481, cseqMethod: "BYE", cseq: 2, atUs: 10_004_000 + (o.answerAfterUs ?? 1_000) }
      ]]])
    })

  it("names the BYE's final where the CANCEL left first on the INVITE's CSeq and the BYE's final came within 64·T1", () => {
    expect([...byeAfterOwnCancelSteps(read(ladder), wire())]).toEqual(["s16"])
    expect([...byeAfterOwnCancelSteps(read(ladder), wire({ answerAfterUs: 32_000_000 }))]).toEqual(["s16"])
  })

  it("names nothing on a 2xx final, a CANCEL of another CSeq or sent after the BYE, a late final, or no run", () => {
    expect(byeAfterOwnCancelSteps(read(ladder), wire({ final: 200 })).size).toBe(0)
    expect(byeAfterOwnCancelSteps(read(ladder), wire({ cancelCSeq: 7 })).size).toBe(0)
    expect(byeAfterOwnCancelSteps(read(ladder), wire({ cancelAtUs: 10_005_000 })).size).toBe(0)
    expect(byeAfterOwnCancelSteps(read(ladder), wire({ answerAfterUs: 32_000_001 })).size).toBe(0)
    expect(byeAfterOwnCancelSteps(read(ladder), runOf()).size).toBe(0)
  })

  it("names nothing where the document scripts no CANCEL before the BYE", () => {
    expect(byeAfterOwnCancelSteps(read(ladder.filter((s) => s.id !== "s11")), wire()).size).toBe(0)
  })

  it("names nothing where the CANCELled INVITE rode a dialog (its To-tag set), or a 2xx to an INVITE reached her before the BYE", () => {
    expect(byeAfterOwnCancelSteps(read(ladder), wire({ inviteTag: "t1" })).size).toBe(0)
    expect(byeAfterOwnCancelSteps(read(ladder), wire({ answeredBefore: true })).size).toBe(0)
  })
})

describe("a caller's early-dialog BYE the system ends toward the callee by a BYE (RFC 3261 §15)", () => {
  const ladder = [
    ...ringing,
    step("s11", "A", "send", { method: "BYE", inDialog: true }),
    step("s14", "B", "expect", { method: "CANCEL" }),
    step("s19", "B", "send", { status: 487, cseqMethod: "INVITE" }),
    step("s20", "B", "expect", { method: "ACK" })
  ]
  /**
   * The caller's wire: her BYE at `callerByeAtUs` (9.999 s) with `callerReason`,
   * and a CANCEL with `cancelReason` 0.1 ms after it, or before it where
   * `cancelFirst`. The callee's wire: 183s under `rang`, our BYE on `byeTag`
   * at 10 s with `calleeReason`, its `final` at `finalAtUs`, our ACK after it,
   * a BYE after that ACK where `byeAfterAck`.
   */
  const callee = (o: {
    readonly rang?: ReadonlyArray<string>
    readonly byeTag?: string
    readonly final?: number
    readonly finalAtUs?: number
    readonly acked?: boolean
    readonly byeAfterAck?: boolean
    readonly callerByeAtUs?: number
    readonly callerReason?: ReadonlyArray<string>
    readonly cancelReason?: ReadonlyArray<string>
    readonly cancelFirst?: boolean
    readonly calleeReason?: ReadonlyArray<string>
  } = {}): Classifier.RunShape => {
    const finalAt = o.finalAtUs ?? 10_002_000
    const byeAt = o.callerByeAtUs ?? 9_999_000
    const bye = { step: "s11", method: "BYE", cseqMethod: "BYE", cseq: 2, atUs: byeAt, ...(o.callerReason === undefined ? {} : { reason: o.callerReason }) }
    const cancel = { method: "CANCEL", cseqMethod: "CANCEL", cseq: 1, atUs: byeAt + (o.cancelFirst === true ? -100 : 100), ...(o.cancelReason === undefined ? {} : { reason: o.cancelReason }) }
    return runOf({
      byeAheadOfInviteFinal: new Set(["A"]),
      sent: new Map([["A", o.cancelFirst === true ? [cancel, bye] : [bye, cancel]], ["B", [
        ...(o.rang ?? ["t1"]).map((toTag) => ({ status: 183, cseqMethod: "INVITE", cseq: 1, toTag, atUs: 1_000_000 })),
        { status: o.final ?? 487, cseqMethod: "INVITE", cseq: 1, toTag: "t1", atUs: finalAt }
      ]]]),
      receptions: new Map([["B", [
        { method: "INVITE", cseqMethod: "INVITE", cseq: 1, atUs: 0 },
        { method: "BYE", cseqMethod: "BYE", cseq: 2, toTag: o.byeTag ?? "t1", atUs: 10_000_000, ...(o.calleeReason === undefined ? {} : { reason: o.calleeReason }) },
        ...(o.acked === false ? [] : [{ method: "ACK", cseqMethod: "ACK", cseq: 1, toTag: "t1", atUs: finalAt + 1_000 }]),
        ...(o.byeAfterAck === true ? [{ method: "BYE", cseqMethod: "BYE", cseq: 3, toTag: "t1", atUs: finalAt + 2_000 }] : [])
      ]]])
    })
  }

  it("names the system's CANCEL step on the callee's one early dialog it BYEd, its final ACKed within 64·T1", () => {
    expect([...earlyByeRelayedAsByeSteps(read(ladder), callee())]).toEqual(["s14"])
    expect([...earlyByeRelayedAsByeSteps(read(ladder), callee({ final: 200, byeAfterAck: true }))]).toEqual(["s14"])
  })

  it("names nothing on two early dialogs, a BYE on no early dialog, a final before the BYE or past 64·T1, or one left open", () => {
    expect(earlyByeRelayedAsByeSteps(read(ladder), callee({ rang: ["t1", "t2"] })).size).toBe(0)
    expect(earlyByeRelayedAsByeSteps(read(ladder), callee({ byeTag: "t9" })).size).toBe(0)
    expect(earlyByeRelayedAsByeSteps(read(ladder), callee({ finalAtUs: 9_999_000 })).size).toBe(0)
    expect(earlyByeRelayedAsByeSteps(read(ladder), callee({ finalAtUs: 42_000_001 })).size).toBe(0)
    expect(earlyByeRelayedAsByeSteps(read(ladder), callee({ acked: false })).size).toBe(0)
    expect(earlyByeRelayedAsByeSteps(read(ladder), callee({ final: 200 })).size).toBe(0)
  })

  it("names nothing where the caller's final reached her before her BYE left", () => {
    expect(earlyByeRelayedAsByeSteps(read(ladder), { ...callee(), byeAheadOfInviteFinal: new Set() }).size).toBe(0)
  })

  it("names nothing where her CANCEL left before her BYE, or the callee took our BYE before hers left", () => {
    expect(earlyByeRelayedAsByeSteps(read(ladder), callee({ cancelFirst: true })).size).toBe(0)
    expect(earlyByeRelayedAsByeSteps(read(ladder), callee({ callerByeAtUs: 10_000_001 })).size).toBe(0)
  })

  it("holds our BYE to the Reason of her BYE, or of her CANCEL where her BYE stated none, relayed whole", () => {
    const cause = 'Q.850;cause=16;text="Normal call clearing"'
    expect([...earlyByeRelayedAsByeSteps(read(ladder), callee({ callerReason: [cause], calleeReason: [cause] }))]).toEqual(["s14"])
    expect([...earlyByeRelayedAsByeSteps(read(ladder), callee({ cancelReason: [cause], calleeReason: [cause] }))]).toEqual(["s14"])
    expect(earlyByeRelayedAsByeSteps(read(ladder), callee({ callerReason: [cause] })).size).toBe(0)
    expect(earlyByeRelayedAsByeSteps(read(ladder), callee({ callerReason: [cause], calleeReason: ["Q.850;cause=16"] })).size).toBe(0)
    expect(earlyByeRelayedAsByeSteps(read(ladder), callee({ cancelReason: [cause] })).size).toBe(0)
  })
})

describe("a CANCEL past the INVITE's 2xx (RFC 3261 §9.1, §9.2)", () => {
  const cancelPastAnswer = [
    step("s1", "A", "send", { method: "INVITE" }),
    step("s3", "B", "expect", { method: "INVITE" }),
    step("s9", "B", "send", { status: 200, cseqMethod: "INVITE" }),
    step("s10", "A", "expect", { status: 200, cseqMethod: "INVITE" }),
    step("s11", "A", "send", { method: "CANCEL" }),
    step("s12", "A", "expect", { status: 200, cseqMethod: "CANCEL" }),
    step("s13", "B", "expect", { method: "CANCEL" }),
    step("s14", "A", "send", { method: "ACK", inDialog: true }),
    step("s16", "B", "expect", { method: "ACK", inDialog: true })
  ]
  const answeredRun = receiving({ A: [{ status: 200, cseqMethod: "INVITE" }, { status: 200, cseqMethod: "CANCEL" }] })

  it("names the caller's 200 to it where a 200 reached her, and the CANCEL toward the callee that answered", () => {
    expect([...cancelPastAnswerSteps(read(cancelPastAnswer), answeredRun)].sort()).toEqual(["s12", "s13"])
    expect([...cancelPastAnswerSteps(read(cancelPastAnswer), runOf())]).toEqual(["s13"])
  })

  it("names nothing for a CANCEL that left before the 2xx", () => {
    const cancelBeforeAnswer = [
      step("s1", "A", "send", { method: "INVITE" }),
      step("s3", "B", "expect", { method: "INVITE" }),
      step("s11", "A", "send", { method: "CANCEL" }),
      step("s12", "A", "expect", { status: 200, cseqMethod: "CANCEL" }),
      step("s13", "B", "expect", { method: "CANCEL" }),
      step("s9", "B", "send", { status: 200, cseqMethod: "INVITE" }),
      step("s10", "A", "expect", { status: 200, cseqMethod: "INVITE" })
    ]
    expect(cancelPastAnswerSteps(read(cancelBeforeAnswer), answeredRun).size).toBe(0)
  })
})

describe("a callee's 2xx that left before the caller's CANCEL (RFC 3261 §9.2)", () => {
  const callAB: ReadonlyArray<Classifier.DocumentAttempt> = [{ call: "c1", callerLeg: "A", leg: "B" }]
  const crossing = [
    ...ringing,
    step("s11", "B", "send", { status: 200, cseqMethod: "INVITE" }),
    step("s12", "A", "send", { method: "CANCEL" }),
    step("s13", "A", "expect", { status: 200, cseqMethod: "CANCEL" }),
    step("s14", "A", "expect", { status: 487, cseqMethod: "INVITE" }),
    step("s15", "B", "expect", { method: "CANCEL" })
  ]

  it("names the caller's 487 where her own call's callee answered first", () => {
    expect([...cancelCrossingAnswerSteps(read(crossing, callAB))]).toEqual(["s14"])
  })

  it("names nothing where the CANCEL won, or where no attempt ties the answering leg to her call", () => {
    const cancelWon = [
      ...ringing,
      step("s12", "A", "send", { method: "CANCEL" }),
      step("s13", "A", "expect", { status: 200, cseqMethod: "CANCEL" }),
      step("s15", "B", "expect", { method: "CANCEL" }),
      step("s16", "B", "send", { status: 200, cseqMethod: "INVITE" }),
      step("s14", "A", "expect", { status: 487, cseqMethod: "INVITE" })
    ]
    expect(cancelCrossingAnswerSteps(read(cancelWon, callAB)).size).toBe(0)
    expect(cancelCrossingAnswerSteps(read(crossing)).size).toBe(0)
  })
})

describe("a PRACK the system owes a reliable provisional after its own CANCEL (RFC 3262 §4, RFC 3261 §9.1)", () => {
  /** The caller CANCELs; the system CANCELs the callee, whose reliable 183 crosses it, then fails `status`. */
  const crossed = (status: number, provisionalFirst = false) => {
    const provisional = [
      step("s9", "B", "send", { status: 183, cseqMethod: "INVITE", reliable: true }),
      step("s10", "B", "expect", { method: "PRACK" })
    ]
    const cancel = [
      step("s5", "A", "send", { method: "CANCEL" }),
      step("s8", "B", "expect", { method: "CANCEL" })
    ]
    return [
      step("s1", "A", "send", { method: "INVITE" }),
      step("s3", "B", "expect", { method: "INVITE" }),
      ...(provisionalFirst ? [...provisional, ...cancel] : [...cancel, ...provisional]),
      step("s12", "B", "send", { status, cseqMethod: "INVITE" }),
      step("s13", "B", "expect", { method: "ACK" })
    ]
  }
  const prackAfterOwnCancel = (steps: ReadonlyArray<Classifier.DocumentStep>) =>
    rfcFactsOf(read(steps), runOf()).prackAfterOwnCancelSteps

  it("names the system's PRACK to a provisional that came after its CANCEL, the INVITE failing", () => {
    expect(prackAfterOwnCancel(crossed(487))).toEqual(new Set(["s10"]))
  })

  it("names nothing for a provisional that came before the CANCEL, or where the INVITE is answered 2xx", () => {
    expect(prackAfterOwnCancel(crossed(487, true))).toEqual(new Set())
    expect(prackAfterOwnCancel(crossed(200))).toEqual(new Set())
  })

  it("pairs the k-th PRACK with the k-th reliable provisional: the one owed a provisional before the CANCEL is not named", () => {
    const steps = [
      step("s1", "A", "send", { method: "INVITE" }),
      step("s3", "B", "expect", { method: "INVITE" }),
      step("s4", "B", "send", { status: 180, cseqMethod: "INVITE", reliable: true }),
      step("s5", "A", "send", { method: "CANCEL" }),
      step("s6", "B", "expect", { method: "CANCEL" }),
      step("s7", "B", "send", { status: 183, cseqMethod: "INVITE", reliable: true }),
      step("s8", "B", "expect", { method: "PRACK" }),
      step("s9", "B", "expect", { method: "PRACK" }),
      step("s12", "B", "send", { status: 487, cseqMethod: "INVITE" }),
      step("s13", "B", "expect", { method: "ACK" })
    ]
    expect(prackAfterOwnCancel(steps)).toEqual(new Set(["s9"]))
  })
})

describe("a REFER's outcome reported after a progress NOTIFY (RFC 3515 §2.4.5)", () => {
  const oneNotify = [
    ...answered,
    step("s9", "B", "send", { method: "REFER", inDialog: true }),
    step("s10", "B", "expect", { status: 202, cseqMethod: "REFER", inDialog: true }),
    step("s11", "B", "expect", { method: "NOTIFY", inDialog: true }),
    step("s12", "B", "send", { status: 200, cseqMethod: "NOTIFY", inDialog: true })
  ]
  const progress: Classifier.Reception = { step: "s11", method: "NOTIFY", cseqMethod: "NOTIFY", subscriptionState: "pending", fragStatus: 100 }
  const terminal: Classifier.Reception = { method: "NOTIFY", cseqMethod: "NOTIFY", subscriptionState: "terminated", fragStatus: 403 }

  it("maps the one NOTIFY a document scripts for a REFER to the outcome the run's terminal NOTIFY reports", () => {
    expect([...referOutcomeAtStep(read(oneNotify), receiving({ B: [progress, terminal] }))]).toEqual([["s11", 403]])
  })

  it("names nothing where the document scripts two NOTIFYs, or the run shows no terminal one", () => {
    const twoNotifies = [
      ...oneNotify,
      step("s13", "B", "expect", { method: "NOTIFY", inDialog: true }),
      step("s14", "B", "send", { status: 200, cseqMethod: "NOTIFY", inDialog: true })
    ]
    expect(referOutcomeAtStep(read(twoNotifies), receiving({ B: [progress, terminal] })).size).toBe(0)
    expect(referOutcomeAtStep(read(oneNotify), receiving({ B: [progress] })).size).toBe(0)
    expect(referOutcomeAtStep(read(oneNotify), receiving({ B: [progress, { ...terminal, subscriptionState: "active" }] })).size).toBe(0)
  })
})

describe("the system's provisional to an INVITE the document scripts no 100 for (RFC 3261 §17.2.1)", () => {
  const reinvites = [
    step("s11", "B", "send", { method: "INVITE", inDialog: true }),
    step("s14", "B", "expect", { status: 200, cseqMethod: "INVITE", inDialog: true }),
    step("s17", "B", "send", { method: "INVITE", inDialog: true }),
    step("s18", "B", "expect", { status: 100, cseqMethod: "INVITE", auto: true, inDialog: true }),
    step("s22", "B", "expect", { status: 200, cseqMethod: "INVITE", inDialog: true })
  ]

  it("names the response of the transaction the document scripts no 100 for, and only that one", () => {
    expect([...untriedInviteSteps(read(reinvites))]).toEqual(["s14"])
  })

  it("names nothing on an INVITE the system sent", () => {
    const sent = [
      step("s3", "B", "expect", { method: "INVITE" }),
      step("s5", "B", "send", { status: 180, cseqMethod: "INVITE" })
    ]
    expect(untriedInviteSteps(read(sent)).size).toBe(0)
  })
})

describe("a call placed after the caller's CANCEL (RFC 3261 §9.2)", () => {
  const cancelledFirst = [
    step("s1", "A", "send", { method: "INVITE" }),
    step("s3", "A", "send", { method: "CANCEL" }),
    step("s4", "B", "expect", { method: "INVITE" }),
    step("s5", "A", "expect", { status: 200, cseqMethod: "CANCEL" }),
    step("s6", "A", "expect", { status: 487, cseqMethod: "INVITE" }),
    step("s8", "B", "expect", { method: "CANCEL" })
  ]
  const callAB: ReadonlyArray<Classifier.DocumentAttempt> = [{ call: "c1", callerLeg: "A", leg: "B", status: 487 }]

  it("names the opening INVITE of her own call's leg dialled after her CANCEL and released after", () => {
    expect([...dialledAfterCancelSteps(read(cancelledFirst, callAB))]).toEqual(["s4"])
  })

  it("names nothing where the dial left first, the leg was never released, or no attempt ties the leg to her call", () => {
    const dialledFirst = [cancelledFirst[0]!, cancelledFirst[2]!, cancelledFirst[1]!, ...cancelledFirst.slice(3)]
    expect(dialledAfterCancelSteps(read(dialledFirst, callAB)).size).toBe(0)
    expect(dialledAfterCancelSteps(read(cancelledFirst.filter((s) => s.id !== "s8"), callAB)).size).toBe(0)
    expect(dialledAfterCancelSteps(read(cancelledFirst)).size).toBe(0)
  })
})
