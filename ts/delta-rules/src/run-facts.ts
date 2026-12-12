/**
 * The run facts a delta rule reads beside the document's: what each leg's
 * actor received, sent and opened with, joined to a probe by the document step
 * it rides.
 */
import { type Classifier, type Probe, Wire } from "@sip/pipeline"

/** The run's per-leg facts and the leg each document step rides. */
export interface RunFacts {
  readonly run: Classifier.RunShape
  readonly legOfStep: ReadonlyMap<string, string>
}

/** One leg's run facts, as a rule reads them for the probe's step. */
export interface LegRunFacts {
  readonly leg: string
  /** Every datagram the leg's actor received, retransmissions left out, in wire order. */
  readonly received: ReadonlyArray<Classifier.Reception>
  /** Every datagram the leg's actor sent, retransmissions left out, in wire order. */
  readonly sent: ReadonlyArray<Classifier.Reception>
  /** The `RSeq` of every reliable provisional the leg's actor sent, in run order. */
  readonly sentRSeqs: ReadonlyArray<number>
  /** The headers of the dialog-creating INVITE recorded on the leg; empty where it recorded none. */
  readonly opener: ReadonlyArray<{ readonly name: string; readonly value: string }>
}

/** The run facts of `run`, beside the leg each step of `document` rides. */
export const runFactsOf = (run: Classifier.RunShape, document: Classifier.DocumentShape): RunFacts => ({
  run,
  legOfStep: new Map(document.steps.map((s) => [s.id, s.leg]))
})

/** The run facts of the leg `step` rides; `undefined` for a step the document does not state. */
export const legRunFacts = (facts: RunFacts, step: string): LegRunFacts | undefined => {
  const leg = facts.legOfStep.get(step)
  if (leg === undefined) return undefined
  const run = facts.run
  return {
    leg,
    received: run.receptions.get(leg) ?? [],
    sent: run.sent.get(leg) ?? [],
    sentRSeqs: run.sentRSeqs.get(leg) ?? [],
    opener: run.openers.get(leg) ?? []
  }
}

/** The value the dialog-creating INVITE recorded on the leg `step` rides states for header `name` (canonical). */
export const openerValue = (facts: RunFacts, step: string, name: string): string | undefined =>
  (legRunFacts(facts, step)?.opener ?? []).find((x) => Wire.canonicalName(x.name) === name)?.value

/**
 * The first description the run sent on the leg `step` rides, which opens the
 * leg's session, where it is not the step's own: a party's opening description
 * is relayed as written.
 */
export const openedBefore = (facts: RunFacts, step: string): Classifier.Reception | undefined => {
  const opened = legRunFacts(facts, step)?.received.find((r) => r.origin !== undefined)
  return opened === undefined || opened.step === step ? undefined : opened
}

/**
 * Whether the run shows an OPTIONS request crossing legs: the party of one leg
 * sent one and the party of another leg received one. Where it does, no
 * keepalive exchange of the run is known to be one its receiving hop answered
 * itself (RFC 3261 §11.2).
 */
export const optionsAcrossLegs = (facts: RunFacts): boolean => {
  const legsWithOptions = (byLeg: ReadonlyMap<string, ReadonlyArray<Classifier.Reception>>): ReadonlyArray<string> =>
    [...byLeg].filter(([, datagrams]) => datagrams.some((d) => d.method === "OPTIONS")).map(([leg]) => leg)
  const receivers = legsWithOptions(facts.run.receptions)
  return legsWithOptions(facts.run.sent).some((sender) => receivers.some((receiver) => receiver !== sender))
}

/**
 * Whether the BYE the stray `s` names reached its leg's actor where its sender
 * may send one (RFC 3261 §15): after a final to an INVITE that actor received,
 * or after an INVITE it took from that sender, the early dialog's UAC. The BYE
 * is the one the leg received under the stray's CSeq number; for a stray its
 * step claims, every BYE of that leg no other step claimed. False where the run
 * states no such BYE.
 */
export const byeMayEndDialog = (facts: RunFacts, s: Probe.ShapeProbe): boolean => {
  const leg = s.stray?.leg ?? facts.legOfStep.get(s.step)
  const received = leg === undefined ? [] : facts.run.receptions.get(leg) ?? []
  const byes = received.flatMap((r, at) =>
    r.method === "BYE" &&
      (s.stray === undefined ? r.step === undefined || r.step === s.step : r.cseq === s.stray.cseq)
      ? [at]
      : []
  )
  return byes.length > 0 && byes.every((at) =>
    received.slice(0, at).some((r) => r.method === "INVITE" || (r.cseqMethod === "INVITE" && (r.status ?? 0) >= 200))
  )
}

/** 64·T1 in µs: the longest a non-INVITE transaction waits on its final (RFC 3261 §17.1.2.2 Timer F). */
export const TRANSACTION_TIMEOUT_US = 32_000_000

/**
 * The Reason items of every request of `methods` the actor of a leg other
 * than the one `step` rides sent, one list per request as written (RFC 3326
 * §2): the release causes a party handed the system there.
 */
export const reasonsHandedIn = (
  facts: RunFacts,
  step: string,
  methods: ReadonlyArray<string>
): ReadonlyArray<ReadonlyArray<string>> => {
  const own = facts.legOfStep.get(step)
  return [...facts.run.sent].flatMap(([leg, sent]) =>
    leg === own ? [] : sent.flatMap((r) => (r.method !== undefined && methods.includes(r.method) && r.reason !== undefined ? [r.reason] : []))
  )
}

/**
 * Whether `items` are, byte for byte and each once, the Reason items of one
 * request {@link reasonsHandedIn} reads: a party's release cause relayed
 * whole, no item dropped, changed or added.
 */
export const relaysOneHandedInReason = (
  facts: RunFacts,
  step: string,
  methods: ReadonlyArray<string>,
  items: ReadonlyArray<string>
): boolean => {
  const sorted = (list: ReadonlyArray<string>) => list.map((v) => v.trim()).sort().join("\n")
  return items.length > 0 && reasonsHandedIn(facts, step, methods).some((list) => sorted(list) === sorted(items))
}

/**
 * What the leg `step` rides had its actor send before `step`: every sent
 * datagram the run attributed to an earlier step of the document, in wire order.
 * None for a step the document does not state.
 */
export const sentBefore = (facts: RunFacts, step: string): ReadonlyArray<Classifier.Reception> => {
  const order = [...facts.legOfStep.keys()]
  const at = order.indexOf(step)
  const sent = legRunFacts(facts, step)?.sent ?? []
  return at < 0 ? [] : sent.filter((s) => s.step !== undefined && order.indexOf(s.step) >= 0 && order.indexOf(s.step) < at)
}
