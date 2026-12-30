/**
 * The generic rows' fixtures (`@sip/rfc-delta-rules/test-fixtures`): for each
 * row, the probes it rules (the first row in this package's order that names
 * each) and the same-shape probes it leaves to another row or to no row, in RFC
 * terms. A deployment that places the rows runs them through its placed rules,
 * so a placement that alters a row's predicate fails there.
 */
import { bodyProbe, dropped, headerProbe, minted, shape } from "@sip/delta-rules/test-probes"
import type { Classifier, Probe } from "@sip/pipeline"
import { documentReadingOf } from "@sip/delta-rules/document-reading"
import { type RfcFacts, rfcFactsOf } from "../src/facts.js"

/** One probe, with the facts it is read under where it needs any. */
export interface Seen {
  readonly probe: Probe.Probe
  readonly facts?: RfcFacts
}

/**
 * A same-shape probe a row leaves visible: what it is, and the row that names
 * it first in this package's order, or `undefined` where no row does.
 */
interface Visible extends Seen {
  readonly defect: string
  readonly leftTo: string | undefined
}

/** One row's fixture. */
interface RfcFixture {
  readonly id: string
  /** Probes the row rules: no earlier row names them. */
  readonly named: ReadonlyArray<Seen>
  /** Same-shape probes the row leaves visible. */
  readonly visible: ReadonlyArray<Visible>
}

/** A run that recorded nothing. */
const EMPTY_RUN: Classifier.RunShape = {
  legs: 0,
  openers: new Map(),
  receptions: new Map(),
  sent: new Map(),
  byeAheadOfInviteFinal: new Set()
}

/** The facts a probe is read under where it needs none. */
export const NO_FACTS: RfcFacts = {
  acknowledgedRSeqAtStep: new Map(),
  releasedLegSteps: new Set(),
  roundsPastReleaseSteps: new Set(),
  tryingOnNonInviteSteps: new Map(),
  tryingOnEarlyByeSteps: new Set(),
  byeBesideCancelSteps: new Set(),
  byeAfterOwnCancelSteps: new Set(),
  earlyByeRelayedAsByeSteps: new Set(),
  cancelPastAnswerSteps: new Set(),
  cancelCrossingAnswerSteps: new Set(),
  referOutcomeAtStep: new Map(),
  untriedInviteSteps: new Set(),
  dialledAfterCancelSteps: new Set(),
  teardownCrossAnswerSteps: new Set(),
  teardownCrossRelaySteps: new Map(),
  prackAfterOwnCancelSteps: new Set(),
  facts: { run: EMPTY_RUN, legOfStep: new Map(), callerLegOf: new Map() }
}

/** {@link NO_FACTS} with the facts `over` states. */
const factsWith = (over: Partial<RfcFacts>): RfcFacts => ({ ...NO_FACTS, ...over })

/**
 * {@link NO_FACTS} with a run's per-leg facts stated: `legs` maps each step to
 * the leg it rides, the run carries what each leg received, sent and opened
 * with, and `callers` maps the leg an attempt rang to its call's caller leg.
 */
const ranWith = (
  legs: Readonly<Record<string, string>>,
  run: {
    readonly receptions?: Readonly<Record<string, ReadonlyArray<Classifier.Reception>>>
    readonly sent?: Readonly<Record<string, ReadonlyArray<Classifier.Reception>>>
    readonly openers?: Readonly<Record<string, ReadonlyArray<{ readonly name: string; readonly value: string }>>>
    readonly callers?: Readonly<Record<string, string>>
  }
): RfcFacts =>
  factsWith({
    facts: {
      run: {
        ...EMPTY_RUN,
        receptions: new Map(Object.entries(run.receptions ?? {})),
        sent: new Map(Object.entries(run.sent ?? {})),
        openers: new Map(Object.entries(run.openers ?? {}))
      },
      legOfStep: new Map(Object.entries(legs)),
      callerLegOf: new Map(Object.entries(run.callers ?? {}))
    }
  })

/**
 * The caller who sent her INVITE at s1 on leg A with From `from`, to the
 * address `to`, the run recording it as that leg's dialog-creating INVITE;
 * `steps` ride leg A after it.
 */
const callerSent = (address: { readonly from: string; readonly to?: string }, ...steps: ReadonlyArray<string>): RfcFacts =>
  ranWith(Object.fromEntries([["s1", "A"], ...steps.map((s) => [s, "A"])]), {
    sent: { A: [{ step: "s1", method: "INVITE", cseqMethod: "INVITE", from: address.from }] },
    openers: {
      A: [{ name: "From", value: address.from }, ...(address.to === undefined ? [] : [{ name: "To", value: address.to }])]
    }
  })

/**
 * Leg A's REFER outcome: the transferor's REFER answered 202, the progress
 * NOTIFY its step s11 took (`active`, `100`), then `terminals` terminal NOTIFYs
 * no step claimed reporting 403. The BYE the flow expects next rides
 * `byeLeg` at s15, an earlier expect leg A at s9. `elsewhere` gives leg B a
 * NOTIFY no step claimed too.
 */
const referredOn = (o: { readonly terminals?: number; readonly byeLeg?: string; readonly elsewhere?: boolean } = {}): RfcFacts => {
  const terminal: Classifier.Reception = { method: "NOTIFY", cseqMethod: "NOTIFY", subscriptionState: "terminated", fragStatus: 403 }
  return {
    ...ranWith({ s9: "A", s11: "A", s15: o.byeLeg ?? "A" }, {
      receptions: {
        A: [
          { step: "s11", method: "NOTIFY", cseqMethod: "NOTIFY", subscriptionState: "active", fragStatus: 100 },
          ...Array.from({ length: o.terminals ?? 1 }, () => terminal)
        ],
        ...(o.elsewhere === true ? { B: [terminal] } : {})
      }
    }),
    referOutcomeAtStep: new Map([["s11", 403]])
  }
}
const strayNotify = shape({ shape: "serviced-stray", method: "NOTIFY", action: "auto-reacted" })
const notifyForBye = (at: string) => shape({ shape: "method-substitution", expected: "BYE", observed: "NOTIFY" }, undefined, at)

/** Leg A's session opened by the system's 200 at s8 under sess-id 111; the ACK at s34 comes later. */
const sessionOpenedAt8 = ranWith(
  { s8: "A", s34: "A" },
  { receptions: { A: [{ step: "s8", status: 200, cseqMethod: "INVITE", origin: "o=- 111 100 IN IP4 192.0.2.10" }] } }
)

/** A 200 to the BYE of CSeq 3 that leg A received and no step claimed. */
const byeAnswer200: ReadonlyArray<Classifier.Reception> = [{ status: 200, cseqMethod: "BYE", cseq: 3 }]

/**
 * A teardown crossed with `step` the system's final to a crossing BYE, on leg
 * `stepLeg`; leg A received `received`.
 */
const crossAnsweredAt = (step: string, received: ReadonlyArray<Classifier.Reception> = [], stepLeg = "A"): RfcFacts => ({
  ...ranWith({ [step]: stepLeg }, { receptions: { A: received } }),
  teardownCrossAnswerSteps: new Set([step])
})

/** A 200 that leg `leg` received under CSeq `cseq` and no step claimed. */
const strayAnswer = (cseq: number, leg = "A"): Probe.ShapeProbe => ({
  kind: "shape",
  step: "",
  shapeKind: { shape: "extra-message", method: "200" },
  scope: undefined,
  stray: { leg, cseq }
})

/**
 * The system's BYE at s23 onto leg B, which B's party released by its BYE at
 * s19 (CSeq 3, at `releaseAtUs` in the run, 1 ms where unstated, none where
 * `null`); A's party sent its own BYE at `otherAtUs` (11 ms where unstated,
 * no instant where `null`), or none where `alone`. The release holds on the
 * document's final, or, where `received` is stated, on the run's answer: leg
 * B received `received`.
 */
const relayOnto = (o: {
  readonly received?: ReadonlyArray<Classifier.Reception>
  readonly releaseAtUs?: number | null
  readonly otherAtUs?: number | null
  readonly alone?: true
} = {}): RfcFacts => {
  const at = (value: number | null | undefined, unstated: number) => (value === null ? {} : { atUs: value ?? unstated })
  return {
    ...ranWith({ s19: "B", s22: "A", s23: "B" }, {
      sent: {
        B: [{ step: "s19", method: "BYE", cseqMethod: "BYE", cseq: 3, ...at(o.releaseAtUs, 1_000) }],
        ...(o.alone ? {} : { A: [{ step: "s22", method: "BYE", cseqMethod: "BYE", cseq: 5, ...at(o.otherAtUs, 11_000) }] })
      },
      receptions: { B: o.received ?? [] }
    }),
    teardownCrossRelaySteps: new Map([["s23", { release: "s19", onRunAnswer: o.received !== undefined, callLegs: ["A", "B"] }]])
  }
}
const bye200 = (cseq: number, step?: string): Classifier.Reception =>
  ({ ...(step === undefined ? {} : { step }), status: 200, cseqMethod: "BYE", cseq })

/** One in-dialog step of a teardown document. */
const teardownStep = (id: string, leg: string, op: "send" | "expect", over: Partial<Classifier.DocumentStep>): Classifier.DocumentStep =>
  ({ id, leg, op, auto: false, optional: false, inDialog: true, ...over })

/** The facts of a teardown document of the calls `attempts` states, its run `run`, empty where unstated. */
const teardownFactsOf = (
  steps: ReadonlyArray<Classifier.DocumentStep>,
  attempts: ReadonlyArray<Classifier.DocumentAttempt>,
  run: Classifier.RunShape = EMPTY_RUN
): RfcFacts => rfcFactsOf(documentReadingOf({ unackedFinals: [], calls: 1, attempts, steps }), run)

/** A run whose parties sent the BYEs `byes`, each at its step and instant, one per leg. */
const byesSent = (byes: Readonly<Record<string, { readonly step: string; readonly atUs: number }>>): Classifier.RunShape => ({
  ...EMPTY_RUN,
  sent: new Map(Object.entries(byes).map(([leg, { step, atUs }]) => [leg, [{ step, method: "BYE", cseqMethod: "BYE", cseq: 2, atUs }]] as const))
})

const CALL_AB: ReadonlyArray<Classifier.DocumentAttempt> = [{ call: "c1", callerLeg: "A", leg: "B", status: 200 }]

/**
 * The facts of a document where the party answered the system's BYE 200 and
 * then sent a BYE of its own on the dialog that had ended, answered 481: no
 * teardown crossed.
 */
const endedThenBye = teardownFactsOf([
  teardownStep("s1", "B", "send", { method: "BYE", atUs: 1_000 }),
  teardownStep("s2", "A", "expect", { method: "BYE", atUs: 2_000 }),
  teardownStep("s3", "A", "send", { status: 200, cseqMethod: "BYE", atUs: 3_000 }),
  teardownStep("s4", "B", "expect", { status: 200, cseqMethod: "BYE", atUs: 4_000 }),
  teardownStep("s5", "A", "send", { method: "BYE", atUs: 5_000 }),
  teardownStep("s6", "A", "expect", { status: 481, cseqMethod: "BYE", atUs: 6_000 })
], CALL_AB)

/**
 * The facts of a document where the system's BYE to A has no final, and A's
 * own BYE leaves 40 s later, past that BYE's transaction: no teardown crossed.
 */
const unansweredThenLateBye = teardownFactsOf([
  teardownStep("s19", "B", "send", { method: "BYE", atUs: 0 }),
  teardownStep("s21", "A", "expect", { method: "BYE", atUs: 1_000 }),
  teardownStep("s27", "B", "expect", { status: 408, cseqMethod: "BYE", atUs: 2_000 }),
  teardownStep("s40", "A", "send", { method: "BYE", atUs: 40_001_000 }),
  teardownStep("s41", "A", "expect", { status: 481, cseqMethod: "BYE", atUs: 40_002_000 })
], CALL_AB)

/**
 * The facts of a document where B's BYE was refused 403, its dialog kept, and
 * then a teardown crossed on A with C released: the system's BYE onto B at s23
 * is no BYE onto a released leg, though B's BYE is the run's first.
 */
const refusedPeerThenCross = teardownFactsOf([
  teardownStep("s5", "B", "send", { method: "BYE", atUs: 1_000 }),
  teardownStep("s6", "B", "expect", { status: 403, cseqMethod: "BYE", atUs: 2_000 }),
  teardownStep("s19", "C", "send", { method: "BYE", atUs: 3_000 }),
  teardownStep("s21", "A", "expect", { method: "BYE", atUs: 4_000 }),
  teardownStep("s22", "A", "send", { method: "BYE", atUs: 5_000 }),
  teardownStep("s23", "B", "expect", { method: "BYE", atUs: 6_000 }),
  teardownStep("s25", "A", "expect", { status: 481, cseqMethod: "BYE", atUs: 7_000 }),
  teardownStep("s26", "A", "send", { status: 501, cseqMethod: "BYE", atUs: 8_000 })
], [...CALL_AB, { call: "c1", callerLeg: "A", leg: "C", status: 200 }], byesSent({
  B: { step: "s5", atUs: 1_000 },
  C: { step: "s19", atUs: 3_000 },
  A: { step: "s22", atUs: 5_000 }
}))

const inDialog = (method: string): Probe.MsgScope => ({ kind: "request", method, inDialog: true })
const answering = (status: number, cseqMethod: string): Probe.MsgScope => ({ kind: "response", status, cseqMethod })

const onBye = inDialog("BYE")
const onPrack = inDialog("PRACK")
const on180 = answering(180, "INVITE")
const on200 = answering(200, "INVITE")
const on486 = answering(486, "INVITE")
const on491 = answering(491, "INVITE")
const on200Bye = answering(200, "BYE")
const on200Options = answering(200, "OPTIONS")
const on302 = answering(302, "INVITE")

const ALICE = "<sip:+15555550100@192.0.2.10>"

/** Alice's local number, and the same number with its context stated (RFC 3966 §5.1.5). */
const ALICE_LOCAL = "<sip:5550100@192.0.2.10>"
const ALICE_IN_CONTEXT = "<sip:5550100;phone-context=+1555@192.0.2.10>"

/** The callee's one early dialog the replay ended by a BYE at its CANCEL step s14. */
const BYED_EARLY = factsWith({ earlyByeRelayedAsByeSteps: new Set(["s14"]) })

/** The replay's `observed` to the party's BYE at s16, where the capture answered `captured`. */
const byeAnswered = (captured: number, observed: number): Probe.Probe =>
  shape({ shape: "status-substitution", captured, observed }, answering(observed, "BYE"), "s16")

/** A caller's Reason with the location parameters RFC 3326 §2 lets a cause carry. */
const HANDED_IN_CAUSE = 'Q.850;cause=16;location=LN;text="Normal call clearing"'

/** The Reason on the replay's CANCEL toward the callee at s10 on leg B. */
const cancelReason = (captured: ReadonlyArray<string>, replayed: ReadonlyArray<string>): Probe.Probe =>
  headerProbe({ name: "Reason", step: "s10", scope: { kind: "request", method: "CANCEL", inDialog: false }, captured, replayed })

/**
 * The caller on leg A, whose call rang leg B, CANCELs with Reason `reason` at
 * 5 s; the replay's CANCEL reaches leg B at s10, at 5.002 s.
 */
const cancelledWith = (reason: ReadonlyArray<string>): RfcFacts =>
  ranWith({ s10: "B" }, {
    sent: { A: [{ method: "CANCEL", cseqMethod: "CANCEL", reason, atUs: 5_000_000 }] },
    receptions: { B: [{ step: "s10", method: "CANCEL", cseqMethod: "CANCEL", atUs: 5_002_000 }] },
    callers: { B: "A" }
  })

/** A caller's Reason of the SIP protocol stating a text and no cause. */
const HANDED_IN_TEXT = 'SIP;text="Caller hung up"'

/** The Reason on the replay's BYE toward the callee at s14 on leg B. */
const byeReason = (captured: ReadonlyArray<string>, replayed: ReadonlyArray<string>): Probe.Probe =>
  headerProbe({ name: "Reason", step: "s14", scope: { kind: "request", method: "BYE", inDialog: true }, captured, replayed })

/**
 * The caller on leg A, whose call reached leg B, BYEs with Reason `reason` at
 * 5 s; the replay's BYE reaches leg B at s14, at 5.002 s.
 */
const byedWith = (reason: ReadonlyArray<string>): RfcFacts =>
  ranWith({ s14: "B" }, {
    sent: { A: [{ method: "BYE", cseqMethod: "BYE", reason, atUs: 5_000_000 }] },
    receptions: { B: [{ step: "s14", method: "BYE", cseqMethod: "BYE", atUs: 5_002_000 }] },
    callers: { B: "A" }
  })

/** The Contact the replay alone states on its 2xx to the caller's PRACK at s10. */
const contactOnPrackAnswer = headerProbe({ name: "Contact", step: "s10", scope: answering(200, "PRACK"), replayed: ["<sip:198.51.100.20:5090>"] })

/** Leg A's early dialog `t1`: the replay's 18x under each Contact of `contacts` in turn, then its 2xx to her PRACK at s10 on that dialog. */
const rangUnder = (...contacts: ReadonlyArray<string>): RfcFacts =>
  ranWith({ s10: "A" }, {
    receptions: {
      A: [
        ...contacts.map((contact) => ({ status: 180, cseqMethod: "INVITE", toTag: "t1", contact })),
        { step: "s10", status: 200, cseqMethod: "PRACK", toTag: "t1", contact: "<sip:198.51.100.20:5090>" }
      ]
    }
  })

const contactOnNotifyAnswer = headerProbe({ name: "Contact", step: "s10", scope: answering(200, "NOTIFY"), replayed: ["<sip:198.51.100.20:5090>"] })

/** Leg A's confirmed dialog, the replay's tag `t1`: `before` as she received it, then the replay's 2xx to her NOTIFY at s10. */
const notifiedAfter = (...before: ReadonlyArray<Classifier.Reception>): RfcFacts =>
  ranWith({ s10: "A" }, {
    receptions: { A: [...before, { step: "s10", status: 200, cseqMethod: "NOTIFY", toTag: "t1", contact: "<sip:198.51.100.20:5090>" }] }
  })

const answeredUnder = (contact: string, toTag = "t1"): Classifier.Reception => ({ status: 200, cseqMethod: "INVITE", toTag, contact })

const refusedUnder = (contact: string): Classifier.Reception => ({ status: 488, cseqMethod: "INVITE", toTag: "t1", contact })

const RELAYED_SET = "INVITE, ACK, PRACK, CANCEL, BYE"

/** The peer's Allow the replay alone carries on a 200 to a NOTIFY at `step`, handed in and driven. */
const relayedAllow = (step: string): Probe.Probe =>
  headerProbe({
    name: "Allow",
    step,
    scope: answering(200, "NOTIFY"),
    replayed: [RELAYED_SET],
    inbound: true,
    inboundValues: [RELAYED_SET],
    driven: true
  })

/** The sipfrag of the NOTIFY at s11: the capture's reports a 603 outcome, the replay's its `100` progress. */
const referReport: Probe.Probe = bodyProbe({
  mediaType: "message/sipfrag",
  step: "s11",
  scope: inDialog("NOTIFY"),
  captured: ["SIP/2.0 603 Declined"],
  replayed: ["SIP/2.0 100 Trying"]
})

/** A `session:o=` row of a verbatim run, marked or not as an origin the system mints. */
const mintedOrigin = (minted: boolean): Probe.Probe =>
  bodyProbe({
    mediaType: "application/sdp",
    scope: { kind: "initial-invite" },
    compare: "sdp",
    captured: ["o=- 1000 1000 IN IP4 192.0.2.10"],
    replayed: ["o=- 7 7 IN IP4 192.0.2.10"],
    sdp: { section: "session", line: "o=", ...(minted ? { mintedOrigin: true as const } : {}) }
  })

const onAck = inDialog("ACK")
const onCancel: Probe.MsgScope = { kind: "request", method: "CANCEL", inDialog: false }

/** An in-dialog ACK's `session:o=` row whose captured origin carries sess-id 222. */
const restatedOrigin = (replayed: string): Probe.Probe =>
  bodyProbe({
    mediaType: "application/sdp",
    scope: onAck,
    compare: "sdp",
    step: "s34",
    captured: ["o=- 222 105 IN IP4 192.0.2.10"],
    replayed: [replayed],
    sdp: { section: "session", line: "o=" }
  })

/** An in-dialog ACK's `session:o=` row whose captured sess-version is two above the leg's previous one, the replay's one. */
const steppedOrigin = (readings: { readonly versionStepOne?: true }): Probe.Probe =>
  bodyProbe({
    mediaType: "application/sdp",
    scope: onAck,
    compare: "sdp",
    step: "s34",
    captured: ["o=- 222 107 IN IP4 192.0.2.10"],
    replayed: ["o=- 222 106 IN IP4 192.0.2.10"],
    sdp: { section: "session", line: "o=", ...readings }
  })

/** An in-dialog ACK's `session:o=` row whose captured origin moved to another address, the replay's kept. */
const mendedOrigin = (readings: { readonly originBreakMended?: true }): Probe.Probe =>
  bodyProbe({
    mediaType: "application/sdp",
    scope: onAck,
    compare: "sdp",
    step: "s34",
    captured: ["o=- 222 105 IN IP4 192.0.2.99"],
    replayed: ["o=- 222 106 IN IP4 192.0.2.10"],
    sdp: { section: "session", line: "o=", ...readings }
  })

/** An in-dialog INVITE's To or From toward the caller at s13, as the capture and the replay carried it. */
const towardCaller = (name: "To" | "From", captured: string, replayed: string): Probe.Probe =>
  headerProbe({ name, step: "s13", scope: inDialog("INVITE"), captured: [captured], replayed: [replayed], leg: { role: "caller", direction: "to-caller" } })

/**
 * A run in which the party of leg A sent an in-dialog OPTIONS at s20 and the
 * party of leg B received one: the replay may have relayed the exchange.
 */
const OPTIONS_ACROSS_LEGS = ranWith({ s20: "A" }, {
  sent: { A: [{ step: "s20", method: "OPTIONS", cseqMethod: "OPTIONS" }] },
  receptions: { B: [{ method: "OPTIONS", cseqMethod: "OPTIONS" }] }
})

const KEEPALIVE: ReadonlyArray<RfcFixture> = [
  {
    id: "keepalive-exchange-locally-terminated",
    named: [{
      probe: headerProbe({
        name: "Via",
        scope: on200Options,
        captured: ["SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK776asdhds"],
        replayed: ["SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bKnashds8"]
      })
    }],
    visible: [{
      defect: "a header outside the stack-composed set the replay states on its own keepalive answer, nobody handing it in",
      leftTo: "keepalive-exchange-header-stated",
      probe: headerProbe({ name: "User-to-User", scope: on200Options, replayed: ["04"] })
    }]
  },
  {
    id: "keepalive-exchange-relayed-end-to-end",
    named: [{
      probe: headerProbe({
        name: "Accept",
        scope: on200Options,
        captured: ["application/sdp"],
        inbound: true,
        inboundValues: ["application/sdp, application/isup"]
      })
    }],
    visible: [{
      defect: "a captured Accept item no peer handed in: the capture's own advertisement, not one relayed end to end",
      leftTo: "keepalive-exchange-advertisement",
      probe: headerProbe({
        name: "Accept",
        scope: on200Options,
        captured: ["application/sdp"],
        inbound: true,
        inboundValues: ["application/isup"]
      })
    }, {
      defect: "a handed-in Accept the replay lost on a run that carried an OPTIONS across its legs: a relay loss",
      leftTo: undefined,
      facts: OPTIONS_ACROSS_LEGS,
      probe: headerProbe({
        name: "Accept",
        step: "s20",
        scope: on200Options,
        captured: ["application/sdp"],
        inbound: true,
        inboundValues: ["application/sdp"]
      })
    }]
  },
  {
    id: "keepalive-exchange-advertisement",
    named: [
      { probe: headerProbe({ name: "Accept", scope: on200Options, captured: ["application/sdp"] }) },
      {
        probe: headerProbe({ name: "Allow", step: "s20", scope: on200Options, replayed: ["INVITE, ACK, BYE, OPTIONS"] }),
        facts: ranWith({ s20: "A" }, { sent: { A: [{ step: "s20", method: "OPTIONS", cseqMethod: "OPTIONS" }] } })
      }
    ],
    visible: [{
      defect: "an Accept on the 200 to an in-dialog INFO: off the keepalive exchange",
      leftTo: "capability-set-not-generated",
      probe: headerProbe({ name: "Accept", scope: answering(200, "INFO"), captured: ["application/sdp"] })
    }, {
      defect: "a handed-in Allow narrowed on the keepalive answer of a run that carried an OPTIONS across its legs",
      leftTo: undefined,
      facts: OPTIONS_ACROSS_LEGS,
      probe: headerProbe({
        name: "Allow",
        step: "s20",
        scope: on200Options,
        captured: ["INVITE, ACK, BYE, OPTIONS"],
        replayed: ["INVITE, ACK, BYE"],
        inbound: true,
        inboundValues: ["INVITE, ACK, BYE, OPTIONS"],
        driven: true
      })
    }]
  },
  {
    id: "keepalive-exchange-charging-vector",
    named: [{ probe: headerProbe({ name: "P-Charging-Vector", scope: on200Options, replayed: ["icid-value=b"] }) }],
    visible: [{
      defect: "a P-Charging-Vector on a 2xx to the INVITE: off the keepalive exchange",
      leftTo: undefined,
      probe: headerProbe({ name: "P-Charging-Vector", scope: on200, replayed: ["icid-value=b"] })
    }, {
      defect: "a P-Charging-Vector on the keepalive answer of a run that carried an OPTIONS across its legs",
      leftTo: undefined,
      facts: OPTIONS_ACROSS_LEGS,
      probe: headerProbe({ name: "P-Charging-Vector", step: "s20", scope: on200Options, replayed: ["icid-value=b"] })
    }]
  },
  {
    id: "keepalive-exchange-header-stated",
    named: [{
      probe: headerProbe({ name: "Reason", scope: { kind: "request", method: "OPTIONS", inDialog: true }, captured: ["Q.850;cause=16"], inbound: true })
    }],
    visible: [{
      defect: "a Reason on an out-of-dialog OPTIONS: not the keepalive exchange",
      leftTo: undefined,
      probe: headerProbe({ name: "Reason", scope: { kind: "request", method: "OPTIONS", inDialog: false }, captured: ["Q.850;cause=16"], inbound: true })
    }, {
      defect: "a Reason lost from an in-dialog OPTIONS on a run that carried an OPTIONS across its legs",
      leftTo: undefined,
      facts: OPTIONS_ACROSS_LEGS,
      probe: headerProbe({
        name: "Reason",
        step: "s20",
        scope: { kind: "request", method: "OPTIONS", inDialog: true },
        captured: ["Q.850;cause=16"],
        inbound: true
      })
    }]
  }
]

const STACK_OWNED: ReadonlyArray<RfcFixture> = [
  {
    id: "via-stack-owned",
    named: [{
      probe: headerProbe({
        name: "Via",
        captured: ["SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK776asdhds"],
        replayed: ["SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bKnashds8"]
      })
    }],
    visible: [{
      defect: "a BYE the replay sent with no Via",
      leftTo: undefined,
      probe: headerProbe({ name: "Via", scope: onBye, captured: ["SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK776asdhds"] })
    }]
  },
  {
    id: "call-id-stack-owned",
    named: [{ probe: headerProbe({ name: "Call-ID", captured: ["a84b4c76e66710@192.0.2.10"], replayed: ["f81d4fae7dec@198.51.100.20"] }) }],
    visible: [{
      defect: "a BYE the replay sent with no Call-ID",
      leftTo: undefined,
      probe: headerProbe({ name: "Call-ID", scope: onBye, captured: ["a84b4c76e66710@192.0.2.10"] })
    }]
  },
  {
    id: "content-length-stack-owned",
    named: [
      { probe: headerProbe({ name: "Content-Length", captured: ["142"], replayed: ["158"] }) },
      { probe: headerProbe({ name: "Content-Length", scope: onBye, captured: [], replayed: ["0"] }) }
    ],
    visible: [
      { defect: "a body the replay carries where the capture carried none", leftTo: undefined, probe: headerProbe({ name: "Content-Length", captured: ["0"], replayed: ["158"] }) },
      { defect: "a body the replay dropped", leftTo: undefined, probe: headerProbe({ name: "Content-Length", captured: ["142"], replayed: [] }) }
    ]
  },
  {
    id: "multipart-boundary-stack-owned",
    named: [{
      probe: headerProbe({
        name: "Content-Type",
        captured: ["multipart/mixed;boundary=unique-boundary-1"],
        replayed: ["multipart/mixed;boundary=boundary42"]
      })
    }],
    visible: [
      {
        defect: "a parameter other than the boundary dropped",
        leftTo: undefined,
        probe: headerProbe({
          name: "Content-Type",
          captured: ["multipart/mixed;boundary=a;type=application/sdp"],
          replayed: ["multipart/mixed;boundary=b"]
        })
      },
      {
        defect: "another multipart subtype",
        leftTo: undefined,
        probe: headerProbe({ name: "Content-Type", captured: ["multipart/mixed;boundary=a"], replayed: ["multipart/alternative;boundary=b"] })
      }
    ]
  },
  {
    id: "max-forwards-stack-owned",
    named: [
      { probe: headerProbe({ name: "Max-Forwards", captured: ["70"], replayed: ["69"] }) },
      { probe: headerProbe({ name: "Max-Forwards", scope: on200, captured: ["70"], replayed: [] }) }
    ],
    visible: [{
      defect: "a BYE the replay sent with no Max-Forwards",
      leftTo: undefined,
      probe: headerProbe({ name: "Max-Forwards", scope: onBye, captured: ["70"] })
    }]
  },
  {
    id: "cseq-number-stack-owned",
    named: [{ probe: headerProbe({ name: "CSeq", captured: ["314159 INVITE"], replayed: ["1 INVITE"] }) }],
    visible: [
      { defect: "another method", leftTo: undefined, probe: headerProbe({ name: "CSeq", captured: ["314159 INVITE"], replayed: ["314159 BYE"] }) },
      { defect: "a CSeq the replay dropped", leftTo: undefined, probe: headerProbe({ name: "CSeq", scope: onBye, captured: ["2 BYE"], replayed: [] }) }
    ]
  },
  {
    id: "rseq-stack-owned",
    named: [{ probe: headerProbe({ name: "RSeq", scope: on180, captured: ["988789"], replayed: ["1"] }) }],
    visible: [
      { defect: "an RSeq the replay omits", leftTo: undefined, probe: headerProbe({ name: "RSeq", scope: on180, captured: ["988789"], replayed: [] }) },
      { defect: "an RSeq the capture never carried", leftTo: undefined, probe: headerProbe({ name: "RSeq", scope: on180, captured: [], replayed: ["1"] }) }
    ]
  },
  {
    id: "rack-cseq-stack-owned",
    named: [
      { probe: headerProbe({ name: "RAck", scope: onPrack, captured: ["988789 314159 INVITE"], replayed: ["988789 1 INVITE"] }) },
      {
        probe: headerProbe({ name: "RAck", scope: onPrack, step: "s7", captured: ["988789 314159 INVITE"], replayed: ["4711 1 INVITE"] }),
        facts: factsWith({ acknowledgedRSeqAtStep: new Map([["s7", 4711]]) })
      }
    ],
    visible: [
      {
        defect: "a PRACK of a provisional neither side sent",
        leftTo: undefined,
        probe: headerProbe({ name: "RAck", scope: onPrack, step: "s7", captured: ["988789 314159 INVITE"], replayed: ["4711 1 INVITE"] })
      },
      {
        defect: "a PRACK of another provisional than the actor's",
        leftTo: undefined,
        probe: headerProbe({ name: "RAck", scope: onPrack, step: "s7", captured: ["988789 314159 INVITE"], replayed: ["4712 1 INVITE"] }),
        facts: factsWith({ acknowledgedRSeqAtStep: new Map([["s7", 4711]]) })
      },
      {
        defect: "another method",
        leftTo: undefined,
        probe: headerProbe({ name: "RAck", scope: onPrack, captured: ["988789 314159 INVITE"], replayed: ["988789 1 UPDATE"] })
      }
    ]
  },
  {
    id: "contact-host-is-replay-socket",
    named: [{ probe: headerProbe({ name: "Contact", captured: ["<sip:alice@192.0.2.10:5060>"], replayed: ["<sip:alice@198.51.100.20:5080>"] }) }],
    visible: [{
      defect: "a 3xx redirect target moved onto another host: the Contact there names where to retry, not the replay's socket",
      leftTo: undefined,
      probe: headerProbe({
        name: "Contact",
        scope: on302,
        captured: ["<sip:alice@192.0.2.10:5060>"],
        replayed: ["<sip:alice@198.51.100.20:5080>"]
      })
    }]
  },
  {
    id: "contact-advertised-on-locally-answered",
    named: [
      { probe: headerProbe({ name: "Contact", scope: on200Bye, replayed: ["<sip:198.51.100.20:5090>"] }) },
      { probe: contactOnPrackAnswer, facts: rangUnder("<sip:198.51.100.20:5090>") },
      { probe: contactOnPrackAnswer, facts: rangUnder("<sip:198.51.100.21:5090>", "<sip:198.51.100.20:5090>") },
      { probe: contactOnNotifyAnswer, facts: notifiedAfter(answeredUnder("<sip:198.51.100.20:5090>")) },
      {
        probe: contactOnNotifyAnswer,
        facts: notifiedAfter({ method: "INVITE", cseqMethod: "INVITE", from: "<sip:bob@198.51.100.20>;tag=t1", contact: "<sip:198.51.100.20:5090>" })
      },
      {
        probe: contactOnNotifyAnswer,
        facts: notifiedAfter(answeredUnder("<sip:198.51.100.20:5090>"), refusedUnder("<sip:198.51.100.21:5090>"))
      }
    ],
    visible: [
      {
        defect: "a Contact the replay states on a 302: a redirect target, never the stack's own",
        leftTo: undefined,
        probe: headerProbe({ name: "Contact", scope: on302, replayed: ["<sip:198.51.100.20:5090>"] })
      },
      {
        defect: "a Contact on a 2xx to PRACK other than the one its early dialog's 18x stated",
        leftTo: undefined,
        probe: contactOnPrackAnswer,
        facts: rangUnder("<sip:198.51.100.21:5090>")
      },
      {
        defect: "a Contact on a 2xx to PRACK restating an earlier 18x's, the last 18x having changed it",
        leftTo: undefined,
        probe: contactOnPrackAnswer,
        facts: rangUnder("<sip:198.51.100.20:5090>", "<sip:198.51.100.21:5090>")
      },
      {
        defect: "a Contact on a 2xx to NOTIFY that moves the dialog's target (RFC 3261 §12.2.1.2)",
        leftTo: undefined,
        probe: contactOnNotifyAnswer,
        facts: notifiedAfter(answeredUnder("<sip:198.51.100.20:5090>"), answeredUnder("<sip:198.51.100.21:5090>"))
      },
      {
        defect: "a Contact on a 2xx to NOTIFY the replay stated on a 488 alone, which sets no target",
        leftTo: undefined,
        probe: contactOnNotifyAnswer,
        facts: notifiedAfter(answeredUnder("<sip:198.51.100.21:5090>"), refusedUnder("<sip:198.51.100.20:5090>"))
      },
      {
        defect: "a Contact on a 2xx to NOTIFY the replay stated on another dialog of the leg alone",
        leftTo: undefined,
        probe: contactOnNotifyAnswer,
        facts: notifiedAfter(answeredUnder("<sip:198.51.100.20:5090>", "t2"))
      },
      {
        defect: "a Contact the replay adds on a 2xx to UPDATE: a target refresh (RFC 3261 §12.2)",
        leftTo: undefined,
        probe: headerProbe({ name: "Contact", step: "s10", scope: { kind: "response", status: 200, cseqMethod: "UPDATE" }, replayed: ["<sip:198.51.100.20:5090>"] }),
        facts: rangUnder("<sip:198.51.100.20:5090>")
      }
    ]
  },
  {
    id: "from-to-tag-stack-owned",
    named: [
      { probe: headerProbe({ name: "From", captured: [`${ALICE};tag=1928301774`], replayed: [`${ALICE};tag=a6c85cf`] }) },
      { probe: headerProbe({ name: "To", scope: on200, captured: [`${ALICE};tag=1928301774`], replayed: [`${ALICE};tag=314159`] }) }
    ],
    visible: [
      {
        defect: "a display name dropped beside the tag",
        leftTo: undefined,
        probe: headerProbe({ name: "From", captured: [`"Alice" ${ALICE};tag=1928301774`], replayed: [`${ALICE};tag=a6c85cf`] })
      },
      {
        defect: "a user=phone dropped beside the tag",
        leftTo: undefined,
        probe: headerProbe({
          name: "From",
          captured: ["<sip:+15555550100@192.0.2.10;user=phone>;tag=1928301774"],
          replayed: [`${ALICE};tag=a6c85cf`]
        })
      },
      {
        defect: "a ?headers component added beside the tag",
        leftTo: undefined,
        probe: headerProbe({
          name: "From",
          captured: [`${ALICE};tag=1928301774`],
          replayed: ["<sip:+15555550100@192.0.2.10?Subject=x>;tag=a6c85cf"]
        })
      },
      {
        defect: "another user beside the tag",
        leftTo: undefined,
        probe: headerProbe({ name: "From", captured: [`${ALICE};tag=1928301774`], replayed: ["<sip:+15555550101@192.0.2.10>;tag=a6c85cf"] })
      }
    ]
  },
  {
    id: "dialog-display-name-dropped",
    named: [{
      probe: headerProbe({ name: "From", scope: onBye, captured: ['"Alice" <sip:+15555550100@192.0.2.10>;tag=a'], replayed: ["<sip:+15555550100@192.0.2.10>;tag=b"] })
    }],
    visible: [{
      defect: "the display name dropped on a 2xx to the INVITE: not an in-dialog request",
      leftTo: undefined,
      probe: headerProbe({
        name: "From",
        scope: on200,
        captured: ['"Alice" <sip:+15555550100@192.0.2.10>;tag=a'],
        replayed: ["<sip:+15555550100@192.0.2.10>;tag=b"]
      })
    }]
  },
  {
    id: "caller-dialog-address-kept",
    named: [
      {
        probe: towardCaller("To", "<sip:+15555550100@atlanta.example.com>;tag=a", "<sip:192.0.2.4>;tag=b"),
        facts: callerSent({ from: "<sip:192.0.2.4>;tag=b" }, "s13")
      },
      {
        probe: towardCaller("From", "<sip:+15555550101@atlanta.example.com>;tag=c", "<sip:+15555550101@192.0.2.20>;tag=d"),
        facts: callerSent({ from: "<sip:192.0.2.4>;tag=b", to: "<sip:+15555550101@192.0.2.20>" }, "s13")
      }
    ],
    visible: [
      {
        defect: "her INVITE's URI, a header parameter of her address dropped: not her address whole",
        leftTo: undefined,
        probe: towardCaller("To", "<sip:+15555550100@atlanta.example.com>;tag=a", "<sip:192.0.2.4>;tag=b"),
        facts: callerSent({ from: "<sip:192.0.2.4>;x-note=1;tag=b" }, "s13")
      },
      {
        defect: "a From toward the caller that is not the address her INVITE was sent to",
        leftTo: undefined,
        probe: towardCaller("From", "<sip:+15555550101@atlanta.example.com>;tag=c", "<sip:+15555550101@192.0.2.20>;tag=d"),
        facts: callerSent({ from: "<sip:192.0.2.4>;tag=b", to: "<sip:+15555550199@192.0.2.20>" }, "s13")
      }
    ]
  },
  {
    id: "response-identity-copied-from-request",
    named: [{
      probe: headerProbe({
        name: "From",
        step: "s2",
        scope: answering(100, "INVITE"),
        captured: ['"Alice A. Liddell" <sip:+15555550101@atlanta.example.com>;tag=c'],
        replayed: ['"Alice" <sip:+15555550101@atlanta.example.com>;tag=d'],
        leg: { role: "caller", direction: "to-caller" }
      }),
      facts: callerSent({ from: '"Alice" <sip:+15555550101@atlanta.example.com>;tag=d' }, "s2")
    }, {
      probe: headerProbe({
        name: "To",
        step: "s13",
        scope: onBye,
        captured: [`"Alice" ${ALICE_LOCAL};tag=a`],
        replayed: [`"Alice" ${ALICE_IN_CONTEXT};tag=a`],
        leg: { role: "caller", direction: "to-caller" }
      }),
      facts: callerSent({ from: `"Alice" ${ALICE_IN_CONTEXT};tag=a` }, "s13")
    }, {
      probe: headerProbe({
        name: "To",
        step: "s13",
        scope: inDialog("INVITE"),
        captured: [`"Mueller" ${ALICE};tag=a`],
        replayed: [`"Müller" ${ALICE};tag=a`],
        leg: { role: "caller", direction: "to-caller" }
      }),
      facts: callerSent({ from: `"Müller" ${ALICE};tag=a` }, "s13")
    }, {
      probe: headerProbe({
        name: "From",
        step: "s14",
        scope: on200Bye,
        captured: [`"Alice" ${ALICE_LOCAL};tag=a`],
        replayed: [`"Alice" ${ALICE_IN_CONTEXT};tag=a`],
        inAnsweredRequest: [`"Alice" ${ALICE_IN_CONTEXT};tag=a`],
        leg: { role: "caller", direction: "to-caller" }
      })
    }],
    visible: [{
      defect: "the capture's To differs from her address in a header parameter, not in its URI or display name",
      leftTo: undefined,
      probe: headerProbe({
        name: "To",
        step: "s13",
        scope: onBye,
        captured: [`"Alice" ${ALICE_IN_CONTEXT};tag=a;x-note=1`],
        replayed: [`"Alice" ${ALICE_IN_CONTEXT};tag=a`],
        leg: { role: "caller", direction: "to-caller" }
      }),
      facts: callerSent({ from: `"Alice" ${ALICE_IN_CONTEXT};tag=a` }, "s13")
    }, {
      defect: "a 2xx to BYE whose From is not the From of the BYE it answers",
      leftTo: undefined,
      probe: headerProbe({
        name: "From",
        step: "s14",
        scope: on200Bye,
        captured: [`"Alice" ${ALICE_LOCAL};tag=a`],
        replayed: [`"Alice" ${ALICE_IN_CONTEXT};tag=a`],
        inAnsweredRequest: [`"Alice" ${ALICE_LOCAL};tag=a`],
        leg: { role: "caller", direction: "to-caller" }
      })
    }, {
      defect: "a response From toward the caller that is not the From her INVITE carried",
      leftTo: undefined,
      probe: headerProbe({
        name: "From",
        step: "s2",
        scope: answering(100, "INVITE"),
        captured: ['"Alice A. Liddell" <sip:+15555550101@atlanta.example.com>;tag=c'],
        replayed: ['"Al" <sip:+15555550101@atlanta.example.com>;tag=d'],
        leg: { role: "caller", direction: "to-caller" }
      }),
      facts: callerSent({ from: '"Alice" <sip:+15555550101@atlanta.example.com>;tag=d' }, "s2")
    }]
  },
  {
    id: "sdp-origin-stack-owned",
    named: [{ probe: mintedOrigin(true) }],
    visible: [{ defect: "the same numbers-only row the confrontation did not read as a minted origin", leftTo: undefined, probe: mintedOrigin(false) }]
  },
  {
    id: "sdp-session-id-restated",
    named: [{ probe: restatedOrigin("o=- 111 105 IN IP4 192.0.2.10"), facts: sessionOpenedAt8 }],
    visible: [
      {
        defect: "a sess-id that is not the one the leg's session opened with: the replay minted it",
        leftTo: undefined,
        probe: restatedOrigin("o=- 333 105 IN IP4 192.0.2.10"),
        facts: sessionOpenedAt8
      },
      {
        defect: "the restated description out of RFC 4566 §5 line order (a= ahead of c=): its `order` row",
        leftTo: undefined,
        probe: bodyProbe({
          mediaType: "application/sdp",
          scope: onAck,
          compare: "sdp",
          step: "s34",
          captured: ["m=audio 4000 RTP/AVP 8", "c=IN IP4 192.0.2.10", "a=sendrecv"],
          replayed: ["m=audio 4000 RTP/AVP 8", "a=sendrecv", "c=IN IP4 192.0.2.10"],
          sdp: { section: "m0", line: "order" }
        }),
        facts: sessionOpenedAt8
      }
    ]
  },
  {
    id: "sdp-version-step-one",
    named: [{ probe: steppedOrigin({ versionStepOne: true }) }],
    visible: [
      {
        defect: "the same gap the confrontation did not read as a step of one: the replay jumped too, or stands above the capture",
        leftTo: undefined,
        probe: steppedOrigin({})
      }
    ]
  },
  {
    id: "sdp-origin-break-mended",
    named: [{ probe: mendedOrigin({ originBreakMended: true }) }],
    visible: [
      {
        defect: "the same row the confrontation did not read as a mended break: the replay stepped over an unchanged description, or broke its own session too",
        leftTo: undefined,
        probe: mendedOrigin({})
      }
    ]
  }
]

const SENDER_OWNED: ReadonlyArray<RfcFixture> = [
  {
    id: "refer-progress-notify-state",
    named: [{
      probe: headerProbe({ name: "Subscription-State", step: "s11", scope: inDialog("NOTIFY"), captured: ["terminated"], replayed: ["pending"] }),
      facts: factsWith({ referOutcomeAtStep: new Map([["s11", 603]]) })
    }],
    visible: [{
      defect: "a progress state on a NOTIFY the run shows no terminal NOTIFY following",
      leftTo: undefined,
      probe: headerProbe({ name: "Subscription-State", step: "s11", scope: inDialog("NOTIFY"), captured: ["terminated"], replayed: ["pending"] })
    }]
  },
  {
    id: "release-cause-value-not-compared",
    named: [{ probe: headerProbe({ name: "Reason", scope: on486, captured: ["Q.850;cause=16"], replayed: ["Q.850 ;cause=16"] }) }],
    visible: [{ defect: "another cause", leftTo: undefined, probe: headerProbe({ name: "Reason", scope: on486, captured: ["Q.850;cause=16"], replayed: ["Q.850;cause=31"] }) }]
  },
  {
    id: "session-refresh-interval-withheld",
    named: [{ probe: headerProbe({ name: "Session-Expires", inbound: true, captured: ["1800"] }) }],
    visible: [{
      defect: "an interval the replay states where the capture stated another",
      leftTo: undefined,
      probe: headerProbe({ name: "Session-Expires", inbound: true, captured: ["1800"], replayed: ["0"] })
    }]
  },
  {
    id: "charging-vector-own-reinvite-toward-caller-varies",
    named: [{
      probe: headerProbe({
        name: "P-Charging-Vector",
        scope: inDialog("INVITE"),
        captured: ["icid-value=p"],
        replayed: ["icid-value=b"],
        inbound: true,
        inboundValues: ["icid-value=b"],
        leg: { role: "caller", direction: "to-caller" }
      })
    }],
    visible: [{
      defect: "a vector no peer handed in, on a re-INVITE toward the callee",
      leftTo: undefined,
      probe: headerProbe({
        name: "P-Charging-Vector",
        scope: inDialog("INVITE"),
        captured: ["icid-value=c"],
        replayed: ["icid-value=b"],
        inbound: true,
        inboundValues: ["icid-value=c"],
        leg: { role: "dialled", direction: "to-callee" }
      })
    }]
  },
  {
    id: "timestamp-restated",
    named: [{ probe: headerProbe({ name: "Timestamp", scope: onBye, captured: ["1789651651"], replayed: ["113.010"] }) }],
    visible: [{
      defect: "a delay part on a request: an echo's, never a request's own reading",
      leftTo: undefined,
      probe: headerProbe({ name: "Timestamp", scope: onBye, captured: ["1789651651"], replayed: ["113.010 0.5"] })
    }]
  },
  {
    id: "response-timestamp-echoed",
    named: [{ probe: headerProbe({ name: "Timestamp", scope: on200, replayed: ["1234"] }) }],
    visible: [{ defect: "a Timestamp the replay states on a request", leftTo: undefined, probe: headerProbe({ name: "Timestamp", replayed: ["1234"] }) }]
  },
  {
    id: "reason-stated-on-cancel",
    named: [
      { probe: cancelReason(["Q.850;cause=16"], [HANDED_IN_CAUSE]), facts: cancelledWith([HANDED_IN_CAUSE]) },
      { probe: cancelReason([], [HANDED_IN_CAUSE]), facts: cancelledWith([HANDED_IN_CAUSE]) },
      { probe: cancelReason(["SIP;cause=0"], [HANDED_IN_TEXT]), facts: cancelledWith([HANDED_IN_TEXT]) },
      { probe: byeReason(["Q.850;cause=16"], [HANDED_IN_CAUSE]), facts: byedWith([HANDED_IN_CAUSE]) },
      { probe: byeReason([], [HANDED_IN_CAUSE]), facts: byedWith([HANDED_IN_CAUSE]) }
    ],
    visible: [
      {
        defect: "a captured cause the caller's item of that protocol states otherwise",
        leftTo: undefined,
        probe: cancelReason(["SIP;cause=0"], ["SIP;cause=487"]),
        facts: cancelledWith(["SIP;cause=487"])
      },
      {
        defect: "a captured parameter dropped beside a cause the caller never stated",
        leftTo: undefined,
        probe: cancelReason(['SIP;cause=0;text="Busy"'], [HANDED_IN_TEXT]),
        facts: cancelledWith([HANDED_IN_TEXT])
      },
      {
        defect: "a captured item of a protocol the caller's Reason does not state",
        leftTo: undefined,
        probe: cancelReason(["Q.850;cause=16"], [HANDED_IN_TEXT]),
        facts: cancelledWith([HANDED_IN_TEXT])
      },
      {
        defect: "a BYE whose Reason changed the caller's cause",
        leftTo: undefined,
        probe: byeReason(["Q.850;cause=16"], ["Q.850;cause=31"]),
        facts: byedWith(["Q.850;cause=16"])
      },
      {
        defect: "a BYE relaying one item of the caller's two",
        leftTo: undefined,
        probe: byeReason(["SIP;cause=200", "Q.850;cause=16"], ["Q.850;cause=16"]),
        facts: byedWith(["SIP;cause=200", "Q.850;cause=16"])
      },
      {
        defect: "a BYE stating a Reason no one handed in, where the capture's stated none",
        leftTo: undefined,
        probe: byeReason([], ["Q.850;cause=31"]),
        facts: byedWith(["Q.850;cause=16"])
      },
      {
        defect: "a CANCEL whose Reason lost the captured cause",
        leftTo: undefined,
        probe: cancelReason(["Q.850;cause=16"], ['SIP;cause=487;text="Request Terminated"']),
        facts: cancelledWith(['SIP;cause=487;text="Request Terminated"'])
      },
      {
        defect: "a cause of the stack's own stated beside the caller's",
        leftTo: undefined,
        probe: cancelReason(["Q.850;cause=16"], [HANDED_IN_CAUSE, 'SIP;cause=487;text="Request Terminated"']),
        facts: cancelledWith([HANDED_IN_CAUSE])
      },
      {
        defect: "an item of the caller's Reason dropped",
        leftTo: undefined,
        probe: cancelReason(["Q.850;cause=16"], [HANDED_IN_CAUSE]),
        facts: cancelledWith([HANDED_IN_CAUSE, "SIP;cause=200"])
      },
      {
        defect: "a parameter the capture stated dropped",
        leftTo: undefined,
        probe: cancelReason(['Q.850;cause=16;text="Normal"'], ["Q.850;cause=16"]),
        facts: cancelledWith(["Q.850;cause=16"])
      },
      {
        defect: "the Reason of a party whose call did not ring the callee",
        leftTo: undefined,
        probe: cancelReason([], [HANDED_IN_CAUSE]),
        facts: ranWith({ s10: "B" }, {
          sent: { C: [{ method: "BYE", cseqMethod: "BYE", reason: [HANDED_IN_CAUSE], atUs: 4_000_000 }] },
          receptions: { B: [{ step: "s10", method: "CANCEL", cseqMethod: "CANCEL", atUs: 5_002_000 }] },
          callers: { B: "A" }
        })
      },
      {
        defect: "the caller's Reason on a CANCEL she sent after ours reached the callee",
        leftTo: undefined,
        probe: cancelReason([], [HANDED_IN_CAUSE]),
        facts: ranWith({ s10: "B" }, {
          sent: { A: [{ method: "CANCEL", cseqMethod: "CANCEL", reason: [HANDED_IN_CAUSE], atUs: 5_003_000 }] },
          receptions: { B: [{ step: "s10", method: "CANCEL", cseqMethod: "CANCEL", atUs: 5_002_000 }] },
          callers: { B: "A" }
        })
      }
    ]
  }
]

/** The Supported line the peer handed in. */
const PEER_SUPPORTED = "100rel, timer"

/** The Supported line the other party handed in on the call's earlier messages. */
const OTHER_SUPPORTED = "replaces"

/**
 * A Supported `replayed` on a message `scope` at `step` whose captured side
 * carried none, `relayInput` the line of this message's relay input, every
 * line of the call handed in.
 */
const peerSupported = (scope: Probe.MsgScope, step: string, replayed = PEER_SUPPORTED, relayInput = PEER_SUPPORTED): Probe.Probe =>
  headerProbe({
    name: "Supported",
    step,
    scope,
    replayed: [replayed],
    inbound: true,
    inboundValues: [PEER_SUPPORTED, OTHER_SUPPORTED],
    inRelayInput: [relayInput],
    driven: true
  })

/**
 * Leg A's party sent an INVITE of CSeq 2, on the dialog `toTag` names (none:
 * outside any dialog), and received its 200 at s30.
 */
const answeredOnLeg = (toTag: string | undefined): RfcFacts =>
  ranWith({ s30: "A" }, {
    sent: { A: [{ method: "INVITE", cseqMethod: "INVITE", cseq: 2, atUs: 100, ...(toTag === undefined ? {} : { toTag }) }] },
    receptions: { A: [{ step: "s30", status: 200, cseqMethod: "INVITE", cseq: 2, atUs: 200, toTag: "b" }] }
  })

const CAPABILITY: ReadonlyArray<RfcFixture> = [
  {
    id: "capability-set-relayed-past-release",
    named: [{ probe: relayedAllow("s20"), facts: factsWith({ releasedLegSteps: new Set(["s20"]) }) }],
    visible: [{
      defect: "the peer's advertisement carried on a response before its leg released, where the capture stated none",
      leftTo: undefined,
      probe: relayedAllow("s17"),
      facts: factsWith({ releasedLegSteps: new Set(["s20"]) })
    }]
  },
  {
    id: "method-not-allowed-states-allow",
    named: [{ probe: headerProbe({ name: "Allow", scope: answering(405, "INVITE"), replayed: [RELAYED_SET] }) }],
    visible: [{
      defect: "an Allow the replay states on a 403, which RFC 3261 §8.2.1 does not ask for",
      leftTo: "capability-set-added-by-stack",
      probe: headerProbe({ name: "Allow", scope: answering(403, "INVITE"), replayed: [RELAYED_SET] })
    }]
  },
  {
    id: "in-dialog-supported-relayed",
    named: [
      { probe: peerSupported(inDialog("INVITE"), "s40") },
      { probe: peerSupported(on200, "s30"), facts: answeredOnLeg("b") },
      // The peer's option tags, the list re-joined without its whitespace: one value (RFC 3261 §7.3.1).
      { probe: peerSupported(on200, "s30", "100rel,timer"), facts: answeredOnLeg("b") }
    ],
    visible: [
      {
        defect: "a Supported that is not the line the peer handed in",
        leftTo: undefined,
        probe: peerSupported(inDialog("INVITE"), "s40", `${PEER_SUPPORTED}, replaces`)
      },
      {
        defect: "the peer's Supported relayed on the initial INVITE, where the capture's carried none",
        leftTo: undefined,
        probe: peerSupported({ kind: "initial-invite" }, "s2")
      },
      {
        defect: "the peer's Supported relayed on the 2xx to the initial INVITE",
        leftTo: undefined,
        probe: peerSupported(on200, "s30"),
        facts: answeredOnLeg(undefined)
      },
      {
        defect: "another party's Supported line stated on a re-INVITE whose relay input carried its own",
        leftTo: undefined,
        probe: peerSupported(inDialog("INVITE"), "s40", PEER_SUPPORTED, OTHER_SUPPORTED)
      },
      {
        defect: "the peer's Supported relayed on an ACK, where RFC 3261 §20 Table 3 marks it not applicable",
        leftTo: undefined,
        probe: peerSupported(inDialog("ACK"), "s41")
      }
    ]
  },
  {
    id: "capability-set-added-by-stack",
    named: [
      { probe: headerProbe({ name: "Allow", captured: ["INVITE, ACK"], replayed: ["INVITE, ACK, BYE"] }) },
      {
        probe: headerProbe({ name: "Supported", scope: on200, replayed: ["100rel, replaces"], inbound: true, inboundValues: ["timer"] })
      }
    ],
    visible: [
      { defect: "a set narrowed as well as widened", leftTo: "capability-set-not-generated", probe: headerProbe({ name: "Allow", captured: ["INVITE, ACK"], replayed: ["INVITE, BYE"] }) },
      {
        defect: "a peer's set handed in and relayed, where the capture's message carried none: the sender's statement, not the stack's",
        leftTo: undefined,
        probe: headerProbe({
          name: "Allow-Events",
          replayed: ["talk, hold"],
          inbound: true,
          inboundValues: ["talk, hold"],
          driven: true
        })
      }
    ]
  },
  {
    id: "locally-answered-non-invite-advertisement",
    named: [{ probe: headerProbe({ name: "Accept", scope: on200Bye, captured: ["application/sdp"] }) }],
    visible: [{
      defect: "an Accept the replay left off a 2xx to the INVITE, where RFC 3261 §20 Table 2 lets it stand",
      leftTo: "capability-set-not-generated",
      probe: headerProbe({ name: "Accept", scope: on200, captured: ["application/sdp"] })
    }]
  },
  {
    id: "capability-set-inert-on-transaction-derived",
    named: [
      { probe: dropped("Allow", "INVITE, ACK, BYE", onAck) },
      { probe: dropped("Accept", "application/sdp", onCancel) }
    ],
    visible: [
      {
        defect: "an Allow-Events handed in on an ACK and dropped: outside RFC 3261 §20 Tables 2 and 3",
        leftTo: undefined,
        probe: dropped("Allow-Events", "presence", onAck)
      },
      {
        defect: "a Supported handed in on a CANCEL and dropped, where RFC 3261 §20 Table 3 lets it stand",
        leftTo: undefined,
        probe: dropped("Supported", "timer", onCancel)
      }
    ]
  },
  {
    id: "capability-set-not-generated",
    named: [{ probe: minted("Allow", "INVITE, ACK, BYE") }],
    visible: [{ defect: "tokens the system was handed and the run drove in, dropped", leftTo: undefined, probe: dropped("Allow", "INVITE, ACK, BYE") }]
  }
]

const CAPTURED_ONLY: ReadonlyArray<RfcFixture> = [
  {
    id: "self-date-regenerated",
    named: [{
      probe: headerProbe({
        name: "Date",
        captured: ["Mon, 01 Jan 2024 00:00:00 GMT"],
        inbound: true,
        inboundValues: ["Mon, 01 Jan 2024 00:00:00 GMT"]
      })
    }],
    visible: [{
      defect: "a Date both sides carry: not one the replay left off",
      leftTo: undefined,
      probe: headerProbe({ name: "Date", captured: ["Mon, 01 Jan 2024 00:00:00 GMT"], replayed: ["Tue, 02 Jan 2024 00:00:00 GMT"] })
    }]
  },
  {
    id: "self-timestamp-regenerated",
    named: [{ probe: headerProbe({ name: "Timestamp", captured: ["1234"], inbound: true, inboundValues: ["1234"] }) }],
    visible: [{ defect: "a request's Timestamp dropped from a response the system relayed", leftTo: undefined, probe: dropped("Timestamp", "1234", on200) }]
  },
  {
    id: "minted-final-timestamp-echoed",
    named: [{
      probe: headerProbe({ name: "Timestamp", scope: answering(403, "INVITE"), captured: ["1234"], inbound: true, inboundValues: ["1234"] })
    }],
    visible: [{ defect: "a request's Timestamp dropped from a 2xx the system relayed, its input driven in", leftTo: undefined, probe: dropped("Timestamp", "1234", on200) }]
  },
  {
    id: "minted-glare-rejection-relays-nothing",
    named: [{ probe: headerProbe({ name: "Subject", scope: on491, captured: ["call back"], inbound: true }) }],
    visible: [{
      defect: "a header a relayed 491 dropped, its input driven in",
      leftTo: undefined,
      probe: headerProbe({ name: "Subject", scope: on491, captured: ["call back"], inbound: true, driven: true })
    }]
  },
  {
    id: "glare-rejection-retry-after-not-generated",
    named: [{ probe: headerProbe({ name: "Retry-After", scope: on491, captured: ["2"] }) }],
    visible: [{ defect: "a peer's Retry-After a relayed 491 dropped, its input driven in", leftTo: undefined, probe: dropped("Retry-After", "2", on491) }]
  },
  {
    id: "access-network-context-not-generated",
    named: [{ probe: minted("P-Access-Network-Info", "3GPP-E-UTRAN-FDD") }],
    visible: [{ defect: "a P-Access-Network-Info the system was handed and the run drove in, dropped", leftTo: undefined, probe: dropped("P-Access-Network-Info", "3GPP-E-UTRAN-FDD") }]
  },
  {
    id: "identity-assertion-not-generated",
    named: [{ probe: minted("P-Asserted-Identity", ALICE) }],
    visible: [{ defect: "an assertion the system was handed and the run drove in, dropped", leftTo: undefined, probe: dropped("P-Asserted-Identity", ALICE) }]
  },
  {
    id: "privacy-instruction-not-generated",
    named: [{ probe: minted("Privacy", "id") }],
    visible: [{ defect: "a Privacy the system was handed and the run drove in, dropped", leftTo: undefined, probe: dropped("Privacy", "id") }]
  },
  {
    id: "release-cause-not-generated",
    named: [{ probe: minted("Reason", "Q.850;cause=16", on486) }],
    visible: [{ defect: "a Reason the system was handed and the run drove in, dropped", leftTo: undefined, probe: dropped("Reason", "Q.850;cause=16", on486) }]
  },
  {
    id: "body-descriptor-dropped-with-its-body",
    named: [{
      probe: headerProbe({ name: "Content-Disposition", captured: ["session; handling=required"], inbound: true, driven: true, scope: on180, bodiless: true })
    }],
    visible: [{
      defect: "a descriptor dropped from a message that still carries a body",
      leftTo: undefined,
      probe: headerProbe({ name: "Content-Disposition", captured: ["session; handling=required"], inbound: true, driven: true, scope: on180, bodiless: false })
    }]
  },
  {
    id: "body-metadata-not-generated",
    named: [{ probe: minted("MIME-Version", "1.0") }],
    visible: [{ defect: "a MIME-Version the system was handed and the run drove in, dropped", leftTo: undefined, probe: dropped("MIME-Version", "1.0") }]
  },
  {
    id: "invitation-expiry-not-generated",
    named: [{ probe: minted("Expires", "120") }],
    visible: [{ defect: "an Expires the system was handed and the run drove in, dropped", leftTo: undefined, probe: dropped("Expires", "120") }]
  },
  {
    id: "relay-input-not-driven",
    named: [{ probe: headerProbe({ name: "Subject", scope: onBye, captured: ["call ended"], inbound: true, inboundValues: ["call ended"], driven: false }) }],
    visible: [{
      defect: "a lost item the system was never handed",
      leftTo: undefined,
      probe: headerProbe({ name: "Subject", scope: onBye, captured: ["call ended"], inbound: true, inboundValues: ["call over"], driven: false })
    }]
  }
]

/** A BYE no step claimed, CSeq 2, that leg `leg`'s actor answered on its own. */
const servicedBye = (leg: string): Probe.Probe => ({
  ...(shape({ shape: "serviced-stray", method: "BYE", action: "auto-reacted" }) as Probe.ShapeProbe),
  stray: { leg, cseq: 2 }
})
const BYE_2: Classifier.Reception = { method: "BYE", cseqMethod: "BYE", cseq: 2 }
const answering180: Classifier.Reception = { status: 180, cseqMethod: "INVITE", cseq: 1 }
const answering200: Classifier.Reception = { status: 200, cseqMethod: "INVITE", cseq: 1 }
/** The caller of leg A sent her INVITE, CSeq 1. */
const CALLER_INVITED = { A: [{ step: "s1", method: "INVITE", cseqMethod: "INVITE", cseq: 1 }] }

/** The RAck naming leg B's reliable 180: RSeq 1 to the INVITE of CSeq 1. */
const RACK_1 = { rseq: 1, cseq: 1, method: "INVITE" }

/**
 * Leg B's callee took the INVITE (CSeq 1) at s3 and sent a reliable 180 on
 * To-tag b1, RSeq 1, at s5; the flow expects the CANCEL at s10. A PRACK no step
 * claimed, CSeq 2 on To-tag b1, its RAck `1 1 INVITE`, reached the callee first.
 * Each option changes one thing: `prack` and `provisional` override fields of
 * that PRACK and of that 180; `cancel` has the CANCEL claimed by another step,
 * by none, or left out of the run; `earlier` are received after the INVITE and
 * before the PRACK, `later` after the PRACK and before the CANCEL, `trailing`
 * after the CANCEL.
 */
const prackAheadOfCancel = (
  o: {
    readonly prack?: Partial<Classifier.Reception>
    readonly provisional?: Partial<Classifier.Reception>
    readonly cancel?: "s11" | "unclaimed" | "absent"
    readonly earlier?: ReadonlyArray<Classifier.Reception>
    readonly later?: ReadonlyArray<Classifier.Reception>
    readonly trailing?: ReadonlyArray<Classifier.Reception>
  } = {}
): RfcFacts => {
  const cancel: Classifier.Reception = { method: "CANCEL", cseqMethod: "CANCEL", cseq: 1, atUs: 400_000 }
  const claimed = o.cancel === undefined ? [{ ...cancel, step: "s10" }] : o.cancel === "s11" ? [{ ...cancel, step: "s11" }] : []
  return ranWith({ s3: "B", s5: "B", s7: "B", s10: "B", s11: "B" }, {
    receptions: {
      B: [
        { step: "s3", method: "INVITE", cseqMethod: "INVITE", cseq: 1, atUs: 100_000 },
        ...(o.earlier ?? []),
        { method: "PRACK", cseqMethod: "PRACK", cseq: 2, toTag: "b1", atUs: 300_000, rack: RACK_1, ...o.prack },
        ...(o.later ?? []),
        ...claimed,
        ...(o.cancel === "unclaimed" ? [cancel] : []),
        ...(o.trailing ?? [])
      ]
    },
    sent: { B: [{ step: "s5", status: 180, cseqMethod: "INVITE", cseq: 1, rseq: 1, toTag: "b1", atUs: 200_000, ...o.provisional }] }
  })
}
const inPlaceOfCancel = (observed: string) => shape({ shape: "method-substitution", expected: "CANCEL", observed }, undefined, "s10")
/** A PRACK no step claimed that arrived on leg B under CSeq `cseq`, as a stray of `kind`, answered as `action` where serviced. */
const strayPrack = (kind: "serviced-stray" | "extra-message", cseq = 2, action = "auto-reacted"): Probe.Probe => ({
  ...(shape(kind === "serviced-stray" ? { shape: kind, method: "PRACK", action } : { shape: kind, method: "PRACK" }) as Probe.ShapeProbe),
  stray: { leg: "B", cseq }
})

const SHAPE: ReadonlyArray<RfcFixture> = [
  {
    id: "prack-automatic-stray",
    named: [
      { probe: strayPrack("serviced-stray"), facts: prackAheadOfCancel() },
      { probe: strayPrack("extra-message"), facts: prackAheadOfCancel() },
      { probe: shape({ shape: "extra-message", method: "PRACK" }, undefined, "s10"), facts: prackAheadOfCancel() },
      { probe: inPlaceOfCancel("PRACK"), facts: prackAheadOfCancel() },
      {
        probe: inPlaceOfCancel("PRACK"),
        facts: prackAheadOfCancel({
          earlier: [{ step: "s7", method: "PRACK", cseqMethod: "PRACK", cseq: 2, toTag: "b1", atUs: 250_000, rack: { ...RACK_1, rseq: 5 } }],
          prack: { cseq: 3 }
        })
      },
      {
        probe: inPlaceOfCancel("PRACK"),
        facts: prackAheadOfCancel({
          trailing: [{ method: "PRACK", cseqMethod: "PRACK", cseq: 3, toTag: "b1", atUs: 450_000, rack: { ...RACK_1, rseq: 5 } }]
        })
      }
    ],
    visible: [
      { defect: "an UPDATE the flow never scripted", leftTo: undefined, probe: shape({ shape: "extra-message", method: "UPDATE" }) },
      {
        defect: "a stray PRACK whose RAck names no reliable provisional the leg sent",
        leftTo: undefined,
        probe: strayPrack("serviced-stray"),
        facts: prackAheadOfCancel({ prack: { rack: { ...RACK_1, rseq: 2 } } })
      },
      {
        defect: "a stray PRACK the leg's recording does not hold",
        leftTo: undefined,
        probe: strayPrack("serviced-stray", 9),
        facts: prackAheadOfCancel()
      },
      ...["cseq-backwards", "cseq-skip"].map((action) => ({
        defect: `a stray PRACK acknowledging a reliable provisional under a CSeq out of the dialog's sequence (${action})`,
        leftTo: undefined,
        probe: strayPrack("serviced-stray", 2, action),
        facts: prackAheadOfCancel()
      })),
      {
        defect: "a PRACK where the CANCEL was due, the CANCEL never arriving",
        leftTo: undefined,
        probe: inPlaceOfCancel("PRACK"),
        facts: prackAheadOfCancel({ cancel: "absent" })
      },
      {
        defect: "a PRACK where the CANCEL was due, the CANCEL arriving for no step",
        leftTo: undefined,
        probe: inPlaceOfCancel("PRACK"),
        facts: prackAheadOfCancel({ cancel: "unclaimed" })
      },
      {
        defect: "a PRACK where the CANCEL was due, the CANCEL arriving for another step",
        leftTo: undefined,
        probe: inPlaceOfCancel("PRACK"),
        facts: prackAheadOfCancel({ cancel: "s11" })
      },
      {
        defect: "an UPDATE where the CANCEL was due, the CANCEL arriving after it",
        leftTo: undefined,
        probe: inPlaceOfCancel("UPDATE"),
        facts: prackAheadOfCancel()
      },
      {
        defect: "a PRACK whose RAck names no reliable provisional the leg sent",
        leftTo: undefined,
        probe: inPlaceOfCancel("PRACK"),
        facts: prackAheadOfCancel({ prack: { rack: { ...RACK_1, rseq: 2 } } })
      },
      {
        defect: "a PRACK whose RAck names another INVITE's CSeq",
        leftTo: undefined,
        probe: inPlaceOfCancel("PRACK"),
        facts: prackAheadOfCancel({ prack: { rack: { ...RACK_1, cseq: 2 } } })
      },
      {
        defect: "a PRACK whose RAck names a method other than INVITE",
        leftTo: undefined,
        probe: inPlaceOfCancel("PRACK"),
        facts: prackAheadOfCancel({ prack: { rack: { ...RACK_1, method: "UPDATE" } } })
      },
      {
        defect: "a PRACK whose RAck names a reliable provisional to a request other than INVITE",
        leftTo: undefined,
        probe: inPlaceOfCancel("PRACK"),
        facts: prackAheadOfCancel({ provisional: { cseqMethod: "UPDATE" } })
      },
      {
        defect: "a PRACK on another early dialog than the reliable provisional's",
        leftTo: undefined,
        probe: inPlaceOfCancel("PRACK"),
        facts: prackAheadOfCancel({ prack: { toTag: "b2" } })
      },
      {
        defect: "a PRACK received before the reliable provisional it names was sent",
        leftTo: undefined,
        probe: inPlaceOfCancel("PRACK"),
        facts: prackAheadOfCancel({ provisional: { atUs: 350_000 } })
      },
      {
        defect: "a PRACK naming a reliable provisional a step's PRACK already acknowledged",
        leftTo: undefined,
        probe: inPlaceOfCancel("PRACK"),
        facts: prackAheadOfCancel({
          earlier: [{ step: "s7", method: "PRACK", cseqMethod: "PRACK", cseq: 2, toTag: "b1", atUs: 250_000, rack: RACK_1 }],
          prack: { cseq: 3 }
        })
      },
      {
        defect: "a second PRACK no step claimed, whose RAck names no reliable provisional the leg sent",
        leftTo: undefined,
        probe: inPlaceOfCancel("PRACK"),
        facts: prackAheadOfCancel({
          later: [{ method: "PRACK", cseqMethod: "PRACK", cseq: 3, toTag: "b1", atUs: 350_000, rack: { ...RACK_1, rseq: 2 } }]
        })
      }
    ]
  },
  {
    id: "bye-teardown-cross-stray",
    named: [
      { probe: servicedBye("A"), facts: ranWith({}, { receptions: { A: [answering180, answering200, BYE_2] }, sent: CALLER_INVITED }) },
      { probe: servicedBye("B"), facts: ranWith({}, { receptions: { B: [{ method: "INVITE", cseqMethod: "INVITE", cseq: 1 }, BYE_2] } }) },
      {
        probe: shape({ shape: "serviced-stray", method: "BYE", action: "auto-reacted" }, undefined, "s24"),
        facts: ranWith({ s24: "B" }, { receptions: { B: [{ step: "s3", method: "INVITE", cseqMethod: "INVITE", cseq: 1 }, BYE_2] } })
      }
    ],
    visible: [
      { defect: "a BYE the system sent that no endpoint answered on its own", leftTo: undefined, probe: shape({ shape: "extra-message", method: "BYE" }) },
      {
        defect: "a BYE that reached the caller's early dialog, her INVITE unanswered: RFC 3261 §15 bars the UAS that BYE",
        leftTo: undefined,
        probe: servicedBye("A"),
        facts: ranWith({}, { receptions: { A: [answering180, BYE_2] }, sent: CALLER_INVITED })
      },
      { defect: "a serviced BYE the run states on no leg", leftTo: undefined, probe: servicedBye("A") },
      {
        defect: "a serviced BYE its step places on the caller's early dialog, one of the BYEs no step claimed there coming before any final",
        leftTo: undefined,
        probe: shape({ shape: "serviced-stray", method: "BYE", action: "auto-reacted" }, undefined, "s11"),
        facts: ranWith({ s11: "A" }, {
          receptions: { A: [answering180, BYE_2, answering200, { method: "BYE", cseqMethod: "BYE", cseq: 3 }] },
          sent: CALLER_INVITED
        })
      }
    ]
  },
  {
    id: "ack-copy-relayed-once",
    named: [{ probe: shape({ shape: "repeated-request", method: "ACK", copies: 1 }) }],
    visible: [
      { defect: "a second extra copy of the same ACK", leftTo: undefined, probe: shape({ shape: "repeated-request", method: "ACK", copies: 2 }) }
    ]
  },
  {
    id: "trying-on-non-invite-not-reproduced",
    named: [
      {
        probe: shape({ shape: "status-substitution", captured: 100, observed: 481 }, answering(481, "BYE"), "s22"),
        facts: factsWith({ tryingOnNonInviteSteps: new Map([["s22", 481]]) })
      },
      {
        probe: shape({ shape: "status-substitution", captured: 100, observed: 200 }, answering(200, "CANCEL"), "s12"),
        facts: factsWith({ tryingOnNonInviteSteps: new Map([["s12", 200]]) })
      },
      {
        probe: shape({ shape: "status-substitution", captured: 100, observed: 200 }, on200Bye, "s22"),
        facts: factsWith({ tryingOnNonInviteSteps: new Map([["s22", 481]]), tryingOnEarlyByeSteps: new Set(["s22"]) })
      }
    ],
    visible: [
      {
        defect: "a 200 to a BYE sent after the INVITE's final ended its early dialog",
        leftTo: undefined,
        probe: shape({ shape: "status-substitution", captured: 100, observed: 200 }, on200Bye, "s22"),
        facts: factsWith({ tryingOnNonInviteSteps: new Map([["s22", 481]]) })
      },
      {
        defect: "a 481 to a CANCEL, which RFC 3261 §9.2 answers 200",
        leftTo: undefined,
        probe: shape({ shape: "status-substitution", captured: 100, observed: 481 }, answering(481, "CANCEL"), "s12"),
        facts: factsWith({ tryingOnNonInviteSteps: new Map([["s12", 200]]) })
      }
    ]
  },
  {
    id: "bye-not-relayed-onto-cancelled-early-dialog",
    named: [{ probe: shape({ shape: "missing-message", method: "BYE" }, undefined, "s16"), facts: factsWith({ byeBesideCancelSteps: new Set(["s16"]) }) }],
    visible: [{
      defect: "a BYE missing on a dialog the document shows no CANCEL and BYE of the caller beside",
      leftTo: undefined,
      probe: shape({ shape: "missing-message", method: "BYE" }, undefined, "s16")
    }]
  },
  {
    id: "bye-after-own-cancel-answered-200-or-481",
    named: [
      { probe: byeAnswered(481, 200), facts: factsWith({ byeAfterOwnCancelSteps: new Set(["s16"]) }) },
      { probe: byeAnswered(200, 481), facts: factsWith({ byeAfterOwnCancelSteps: new Set(["s16"]) }) }
    ],
    visible: [
      {
        defect: "a 487 to the BYE after the party's CANCEL: no final RFC 3261 owes a BYE",
        leftTo: undefined,
        probe: byeAnswered(481, 487),
        facts: factsWith({ byeAfterOwnCancelSteps: new Set(["s16"]) })
      },
      {
        defect: "a 200 for a 481 to a BYE no CANCEL of the party went before",
        leftTo: undefined,
        probe: byeAnswered(481, 200)
      }
    ]
  },
  {
    id: "early-dialog-bye-relayed-as-bye",
    named: [
      { probe: shape({ shape: "method-substitution", expected: "CANCEL", observed: "BYE" }, undefined, "s14"), facts: BYED_EARLY },
      { probe: shape({ shape: "missing-message", method: "CANCEL" }, undefined, "s14"), facts: BYED_EARLY },
      { probe: shape({ shape: "method-substitution", expected: "CANCEL", observed: "ACK" }, undefined, "s14"), facts: BYED_EARLY }
    ],
    visible: [
      {
        defect: "an INFO where the capture CANCELled the callee: no request that ends an INVITE",
        leftTo: undefined,
        probe: shape({ shape: "method-substitution", expected: "CANCEL", observed: "INFO" }, undefined, "s14"),
        facts: BYED_EARLY
      },
      {
        defect: "a CANCEL missing toward a callee the run shows no BYE ending",
        leftTo: undefined,
        probe: shape({ shape: "missing-message", method: "CANCEL" }, undefined, "s14")
      }
    ]
  },
  {
    id: "cancelled-call-not-dialled",
    named: [{ probe: shape({ shape: "missing-message", method: "INVITE" }, undefined, "s4"), facts: factsWith({ dialledAfterCancelSteps: new Set(["s4"]) }) }],
    visible: [{
      defect: "a CANCEL missing on the leg the capture dialled after the caller's CANCEL: the replay dialled it all the same",
      leftTo: undefined,
      probe: shape({ shape: "missing-message", method: "CANCEL" }, undefined, "s4"),
      facts: factsWith({ dialledAfterCancelSteps: new Set(["s4"]) })
    }]
  },
  {
    id: "cancel-past-answer-not-relayed",
    named: [
      {
        probe: shape({ shape: "method-substitution", expected: "CANCEL", observed: "ACK" }, undefined, "s13"),
        facts: factsWith({ cancelPastAnswerSteps: new Set(["s13"]) })
      },
      {
        probe: shape({ shape: "missing-message", method: "CANCEL" }, undefined, "s13"),
        facts: factsWith({ cancelPastAnswerSteps: new Set(["s13"]) })
      }
    ],
    visible: [
      {
        defect: "an INVITE where the capture relayed a CANCEL past the answer: no ACK or BYE follows it",
        leftTo: undefined,
        probe: shape({ shape: "method-substitution", expected: "CANCEL", observed: "INVITE" }, undefined, "s13"),
        facts: factsWith({ cancelPastAnswerSteps: new Set(["s13"]) })
      },
      {
        defect: "a CANCEL missing toward a callee that had not answered when it left",
        leftTo: undefined,
        probe: shape({ shape: "missing-message", method: "CANCEL" }, undefined, "s13")
      }
    ]
  },
  {
    id: "prack-skipped-after-own-cancel",
    named: [
      {
        probe: shape({ shape: "missing-message", method: "PRACK" }, undefined, "s10"),
        facts: factsWith({ prackAfterOwnCancelSteps: new Set(["s10"]) })
      },
      {
        probe: shape({ shape: "method-substitution", expected: "PRACK", observed: "ACK" }, undefined, "s10"),
        facts: factsWith({ prackAfterOwnCancelSteps: new Set(["s10"]) })
      }
    ],
    visible: [
      {
        defect: "a PRACK missing for a reliable provisional that came before the system's CANCEL",
        leftTo: undefined,
        probe: shape({ shape: "missing-message", method: "PRACK" }, undefined, "s10")
      },
      {
        defect: "a BYE where the capture PRACKed a provisional after the system's CANCEL",
        leftTo: undefined,
        probe: shape({ shape: "method-substitution", expected: "PRACK", observed: "BYE" }, undefined, "s10"),
        facts: factsWith({ prackAfterOwnCancelSteps: new Set(["s10"]) })
      }
    ]
  },
  {
    id: "answer-relayed-ahead-of-crossing-cancel",
    named: [{
      probe: shape({ shape: "status-substitution", captured: 487, observed: 200 }, { kind: "initial-invite" }, "s14"),
      facts: factsWith({ cancelCrossingAnswerSteps: new Set(["s14"]) })
    }],
    visible: [{
      defect: "a 2xx in place of the caller's 487 where no callee answered before her CANCEL",
      leftTo: undefined,
      probe: shape({ shape: "status-substitution", captured: 487, observed: 200 }, { kind: "initial-invite" }, "s14")
    }]
  },
  {
    id: "refer-progress-notify-report",
    named: [{ probe: referReport, facts: factsWith({ referOutcomeAtStep: new Map([["s11", 603]]) }) }],
    visible: [{
      defect: "a terminal NOTIFY of the replay reporting another outcome than the capture's",
      leftTo: undefined,
      probe: referReport,
      facts: factsWith({ referOutcomeAtStep: new Map([["s11", 486]]) })
    }]
  },
  {
    id: "refer-progress-terminal-notify",
    named: [
      { probe: strayNotify, facts: referredOn() },
      { probe: notifyForBye("s15"), facts: referredOn() }
    ],
    visible: [
      {
        defect: "a NOTIFY the flow never scripted on a document with no REFER outcome",
        leftTo: undefined,
        probe: strayNotify
      },
      {
        defect: "a second NOTIFY past the REFER's terminal one",
        leftTo: undefined,
        probe: strayNotify,
        facts: referredOn({ terminals: 2 })
      },
      {
        defect: "a NOTIFY where BYE was due on another leg than the REFER's",
        leftTo: undefined,
        probe: notifyForBye("s15"),
        facts: referredOn({ byeLeg: "B" })
      },
      {
        defect: "a NOTIFY where BYE was due before the REFER's progress NOTIFY",
        leftTo: undefined,
        probe: notifyForBye("s9"),
        facts: referredOn()
      },
      {
        defect: "a NOTIFY no step claimed on a leg beside the REFER's terminal one",
        leftTo: undefined,
        probe: strayNotify,
        facts: referredOn({ elsewhere: true })
      }
    ]
  },
  {
    id: "trying-provisional-unscripted",
    named: [{
      probe: shape({ shape: "status-substitution", captured: 200, observed: 100 }, answering(100, "INVITE"), "s14"),
      facts: factsWith({ untriedInviteSteps: new Set(["s14"]) })
    }],
    visible: [{
      defect: "a 100 on a transaction the document scripts one for",
      leftTo: undefined,
      probe: shape({ shape: "status-substitution", captured: 200, observed: 100 }, answering(100, "INVITE"), "s22"),
      facts: factsWith({ untriedInviteSteps: new Set(["s14"]) })
    }]
  },
  {
    id: "trying-omitted-before-final",
    named: [{ probe: shape({ shape: "trying-omitted", final: 487, afterMs: 2 }, answering(100, "INVITE"), "s13") }],
    visible: [{
      defect: "a final past the 200 ms the server transaction had to send its 100 in",
      leftTo: undefined,
      probe: shape({ shape: "trying-omitted", final: 487, afterMs: 250 }, answering(100, "INVITE"), "s13")
    }]
  },
  {
    id: "request-past-release-answered-481",
    named: [{
      probe: shape({ shape: "status-substitution", captured: 501, observed: 481 }, answering(481, "NOTIFY"), "s28"),
      facts: factsWith({ roundsPastReleaseSteps: new Set(["s28"]) })
    }],
    visible: [{
      defect: "a 481 to a round the peer opened before its leg's release",
      leftTo: undefined,
      probe: shape({ shape: "status-substitution", captured: 501, observed: 481 }, answering(481, "NOTIFY"), "s23"),
      facts: factsWith({ roundsPastReleaseSteps: new Set(["s28"]) })
    }]
  },
  {
    id: "bye-teardown-cross-answered-locally",
    named: [
      { probe: shape({ shape: "status-substitution", captured: 481, observed: 200 }, on200Bye, "s25"), facts: crossAnsweredAt("s25") },
      { probe: shape({ shape: "status-substitution", captured: 501, observed: 200 }, on200Bye, "s27"), facts: crossAnsweredAt("s27") },
      { probe: shape({ shape: "missing-message", method: "BYE" }, undefined, "s23"), facts: relayOnto() },
      { probe: shape({ shape: "missing-message", method: "BYE" }, undefined, "s23"), facts: relayOnto({ received: [bye200(3)] }) },
      {
        probe: shape({ shape: "missing-message", method: "BYE" }, undefined, "s23"),
        facts: relayOnto({ received: [bye200(3), { status: 403, cseqMethod: "BYE", cseq: 4 }] })
      },
      { probe: shape({ shape: "missing-message", method: "481-to-BYE" }, undefined, "s25"), facts: crossAnsweredAt("s25", byeAnswer200) },
      { probe: strayAnswer(3), facts: crossAnsweredAt("s25", byeAnswer200) }
    ],
    visible: [
      {
        defect: "one BYE answered twice: the final the script takes at its step, then a 200 outside the script",
        leftTo: undefined,
        probe: strayAnswer(3),
        facts: crossAnsweredAt("s25", [{ step: "s25", status: 481, cseqMethod: "BYE", cseq: 3 }, ...byeAnswer200])
      },
      {
        defect: "the answer to the crossing BYE missing, a 200 outside the script beside the final a step took to that BYE",
        leftTo: undefined,
        probe: shape({ shape: "missing-message", method: "481-to-BYE" }, undefined, "s25"),
        facts: crossAnsweredAt("s25", [{ step: "s24", status: 501, cseqMethod: "BYE", cseq: 3 }, ...byeAnswer200])
      },
      {
        defect: "a BYE missing onto a leg whose party's BYE the run answered with a non-2xx final besides a 200",
        leftTo: undefined,
        probe: shape({ shape: "missing-message", method: "BYE" }, undefined, "s23"),
        facts: relayOnto({ received: [{ step: "s27", status: 501, cseqMethod: "BYE", cseq: 3 }, bye200(3)] })
      },
      {
        defect: "a BYE missing onto a leg whose party's BYE the run never answered",
        leftTo: undefined,
        probe: shape({ shape: "missing-message", method: "BYE" }, undefined, "s23"),
        facts: relayOnto({ received: [] })
      },
      {
        defect: "a BYE missing onto a leg whose party's BYE the run never answered, a 200 to another BYE of the leg beside it",
        leftTo: undefined,
        probe: shape({ shape: "missing-message", method: "BYE" }, undefined, "s23"),
        facts: relayOnto({ received: [bye200(4)] })
      },
      {
        defect: "a BYE missing onto a leg whose party's BYE left after another party's BYE of the call, in the run",
        leftTo: undefined,
        probe: shape({ shape: "missing-message", method: "BYE" }, undefined, "s23"),
        facts: relayOnto({ otherAtUs: 500 })
      },
      {
        defect: "a BYE missing onto a leg released on the run's answer, its party's BYE after another party's BYE of the call",
        leftTo: undefined,
        probe: shape({ shape: "missing-message", method: "BYE" }, undefined, "s23"),
        facts: relayOnto({ received: [bye200(3)], otherAtUs: 500 })
      },
      {
        defect: "a BYE missing onto a leg whose party's BYE left at the instant another party's BYE of the call left",
        leftTo: undefined,
        probe: shape({ shape: "missing-message", method: "BYE" }, undefined, "s23"),
        facts: relayOnto({ otherAtUs: 1_000 })
      },
      {
        defect: "a BYE missing onto a leg where another party's BYE of the call has no instant in the run",
        leftTo: undefined,
        probe: shape({ shape: "missing-message", method: "BYE" }, undefined, "s23"),
        facts: relayOnto({ otherAtUs: null })
      },
      {
        defect: "a BYE missing onto a leg whose party's BYE has no instant in the run",
        leftTo: undefined,
        probe: shape({ shape: "missing-message", method: "BYE" }, undefined, "s23"),
        facts: relayOnto({ releaseAtUs: null })
      },
      {
        defect: "a BYE missing onto a leg whose party's BYE, the call's only one, has no instant in the run",
        leftTo: undefined,
        probe: shape({ shape: "missing-message", method: "BYE" }, undefined, "s23"),
        facts: relayOnto({ releaseAtUs: null, alone: true })
      },
      {
        defect: "a 481 turned 200 on a BYE the party sent once the system's BYE had ended the dialog, no teardown crossed",
        leftTo: undefined,
        probe: shape({ shape: "status-substitution", captured: 481, observed: 200 }, on200Bye, "s6"),
        facts: endedThenBye
      },
      {
        defect: "a 481 turned 200 on a BYE that left past the transaction of the system's unanswered BYE, no teardown crossed",
        leftTo: undefined,
        probe: shape({ shape: "status-substitution", captured: 481, observed: 200 }, on200Bye, "s41"),
        facts: unansweredThenLateBye
      },
      {
        defect: "a BYE missing onto a leg whose party's BYE was refused 403, its dialog kept",
        leftTo: undefined,
        probe: shape({ shape: "missing-message", method: "BYE" }, undefined, "s23"),
        facts: refusedPeerThenCross
      },
      {
        defect: "a 481 turned 200 on a BYE whose teardown crossed nowhere",
        leftTo: undefined,
        probe: shape({ shape: "status-substitution", captured: 481, observed: 200 }, on200Bye, "s25"),
        facts: crossAnsweredAt("s27")
      },
      {
        defect: "the 200 the capture shows turned 481 on the crossing BYE",
        leftTo: undefined,
        probe: shape({ shape: "status-substitution", captured: 200, observed: 481 }, answering(481, "BYE"), "s25"),
        facts: crossAnsweredAt("s25")
      },
      {
        defect: "a 481 turned 200 on a NOTIFY's answer at the crossing's step",
        leftTo: undefined,
        probe: shape({ shape: "status-substitution", captured: 481, observed: 200 }, answering(200, "NOTIFY"), "s25"),
        facts: crossAnsweredAt("s25")
      },
      {
        defect: "a 100 turned 200 on the crossing BYE, the trying row's to name",
        leftTo: undefined,
        probe: shape({ shape: "status-substitution", captured: 100, observed: 200 }, on200Bye, "s25"),
        facts: crossAnsweredAt("s25")
      },
      {
        defect: "a BYE missing on a leg its party never released",
        leftTo: undefined,
        probe: shape({ shape: "missing-message", method: "BYE" }, undefined, "s23"),
        facts: crossAnsweredAt("s25")
      },
      {
        defect: "the answer to the crossing BYE missing, and no 200 to a BYE outside the script",
        leftTo: undefined,
        probe: shape({ shape: "missing-message", method: "481-to-BYE" }, undefined, "s25"),
        facts: crossAnsweredAt("s25")
      },
      {
        defect: "a 200 outside the script on a leg where no teardown crossed",
        leftTo: undefined,
        probe: strayAnswer(3),
        facts: crossAnsweredAt("s25", byeAnswer200, "B")
      },
      {
        defect: "a 200 outside the script that answers no BYE",
        leftTo: undefined,
        probe: strayAnswer(3),
        facts: crossAnsweredAt("s25", [{ status: 200, cseqMethod: "INVITE", cseq: 3 }])
      }
    ]
  }
]

/** One fixture per generic row, in `RFC_ROWS` order. */
export const RFC_FIXTURES: ReadonlyArray<RfcFixture> = [
  ...KEEPALIVE,
  ...STACK_OWNED,
  ...SENDER_OWNED,
  ...CAPABILITY,
  ...CAPTURED_ONLY,
  ...SHAPE
]
