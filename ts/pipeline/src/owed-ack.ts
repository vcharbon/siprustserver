/**
 * The ACK the system under test owes a 2xx the peer answered its relayed
 * INVITE with, where the peer ends that dialog with a BYE before any ACK of
 * the 2xx reached it ({@link answererEndsDialogFirst}): the capture holds no
 * ACK there, because the far party never sent the one the SUT waits to relay.
 * The SUT ACKs the 2xx itself before it answers that BYE (RFC 3261
 * §13.2.2.4, §15): bare where the INVITE it relayed carried the offer, carrying
 * an answer, every stream rejected, where the 2xx made the offer (RFC 3264 §4,
 * §6). The case expects it: an auto `expect ACK` on the answerer's leg right
 * after its BYE, its body stated by that offer model ({@link offeredIn2xx}).
 * Where the SUT's own BYE ends that dialog first ({@link sutEndsDialogFirst}),
 * the SUT's teardown ACKs the 2xx ahead of that BYE, in the same two forms:
 * the case expects the ACK right before it.
 */
import { Flow, Tokens } from "@sip/contracts"
import type { StepTiming } from "./delay.js"
import type { StepDraft } from "./draft.js"
import { stepId, type StepSource } from "./flowsteps.js"
import { answererEndsDialogFirst, offeredIn2xx, sutEndsDialogFirst } from "./runnable.js"

/**
 * The owed ACK's correlation key (`StepTiming.typeKey`): its own, as no
 * emission on another leg relays into it. Its delay then reads
 * `sut-originated`, measured from the BYE that draws it.
 */
const OWED_ACK_KEY = "owed:ACK"

/** One ACK expectation derived, for the flag. */
export interface OwedAck {
  readonly leg: string
  /** The ACK step, its id settled once the pass returns. */
  readonly step: StepDraft
  /** The 2xx it acknowledges. */
  readonly final: StepDraft
  /** The BYE that draws it: the answerer's, which it follows, or the SUT's, which it precedes. */
  readonly bye: StepDraft
  /** Where it sits against that BYE. */
  readonly placed: "after" | "before"
}

/** One owed ACK found: the 2xx, the BYE, and where the ACK goes. */
interface Owed {
  readonly at: number
  readonly byeAt: number
  /** The index the ACK is inserted at: after the answerer's BYE, before the SUT's. */
  readonly insertAt: number
}

/** The build-up arrays this pass splices into, all parallel to `steps`. */
interface OwedAckInput {
  readonly steps: Array<StepDraft>
  readonly timings: Array<StepTiming>
  readonly sources: Array<StepSource>
}

/**
 * The BYE that draws the SUT's ACK of the 2xx at `at`, and where that ACK
 * goes, or undefined where none does or the leg already states an arrived ACK
 * between the 2xx and the BYE.
 */
const owedAt = (steps: ReadonlyArray<StepDraft>, at: number): Owed | undefined => {
  const answerer = answererEndsDialogFirst(steps, at)?.step
  const bye = answerer ?? sutEndsDialogFirst(steps, at)
  if (bye === undefined) return undefined
  const byeAt = steps.findIndex((s) => s.id === bye)
  if (byeAt < 0 || ackArrives(steps, at, byeAt)) return undefined
  return { at, byeAt, insertAt: answerer === undefined ? byeAt : byeAt + 1 }
}

/**
 * Insert, at each BYE that ends a dialog before any ACK of its 2xx, the ACK
 * the SUT owes that 2xx ({@link owedAt}), and renumber the flow. Mutates the
 * three arrays. Runs before the delays are classified, so the derived arrival
 * is classified like any other: the SUT minted it, measured from the BYE that
 * draws it.
 */
export const expectOwedAcks = (input: OwedAckInput): ReadonlyArray<OwedAck> => {
  const { steps, timings, sources } = input
  const owed = steps.flatMap((_, at) => owedAt(steps, at) ?? [])
  const out = owed.map(({ at, byeAt, insertAt }) => ({
    at,
    byeAt,
    insertAt,
    owed: {
      leg: steps[at]!.leg,
      step: ackOf(steps, timings, at),
      final: steps[at]!,
      bye: steps[byeAt]!,
      placed: insertAt > byeAt ? "after" as const : "before" as const
    }
  }))
  for (const { at, byeAt, insertAt, owed: o } of [...out].sort((a, b) => b.insertAt - a.insertAt)) {
    steps.splice(insertAt, 0, o.step)
    timings.splice(insertAt, 0, {
      leg: o.leg,
      emits: false,
      ts_us: timings[byeAt]!.ts_us,
      typeKey: OWED_ACK_KEY,
      cseq: timings[at]!.cseq,
      timerLinked: false
    })
    sources.splice(insertAt, 0, {
      id: o.step.id,
      pivotLeg: o.leg,
      origLeg: sources[at]!.origLeg,
      msgIdx: sources[at]!.msgIdx,
      emits: false,
      auto: true,
      owed: true
    })
  }
  if (out.length > 0) {
    steps.forEach((step, i) => {
      step.id = stepId(i + 1)
    })
    sources.forEach((source, i) => {
      sources[i] = { ...source, id: stepId(i + 1) }
    })
  }
  return out.map((o) => o.owed)
}

/** Whether the leg of the 2xx at `at` states an arrived ACK before `byeAt`. */
const ackArrives = (steps: ReadonlyArray<StepDraft>, at: number, byeAt: number): boolean =>
  steps
    .slice(at + 1, byeAt)
    .some((s) => s.leg === steps[at]!.leg && s.op === "expect" && Flow.isRequest(s, "ACK"))

/**
 * The auto `expect ACK` of the 2xx at `at`: labelled with the 2xx's captured
 * CSeq, a session description where the 2xx made the offer ({@link
 * offeredIn2xx}), absent elsewhere.
 */
const ackOf = (
  steps: ReadonlyArray<StepDraft>,
  timings: ReadonlyArray<StepTiming>,
  at: number
): StepDraft => ({
  id: "s?",
  leg: steps[at]!.leg,
  op: "expect",
  auto: true,
  in_dialog: true,
  check: "record",
  msg: {
    method: "ACK",
    cseq: timings[at]!.cseq,
    body: { mode: offeredIn2xx(steps, at) ? "sdp-present" : "absent" }
  },
  delay: { ms: 0, from: Tokens.anchorToken({ _tag: "trigger" }), compressible: true, timer_linked: false }
})
