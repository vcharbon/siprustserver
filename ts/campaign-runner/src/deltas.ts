/**
 * A campaign cell's differences classified by delta rules (ADR-0062), where
 * the pack names a classifier and the cell's lane its list (ADR-0060
 * appendix §8). The cell's bundle is confronted for its shapes alone
 * (`@sip/pipeline` `confrontShapes`): a campaign cell names no flows document,
 * so no header probe arises, and its bodies stay the interpreter's to judge.
 * Each probe is classified by the lane's list.
 *
 * A verdict failure is stated as the rule that names it where the probes it
 * yields at its own place (its step, or the leg and CSeq of a datagram no step
 * claimed) are one or more, each `accepted` by the lane's list. A failure no
 * probe answers, one a probe of another class answers, and a bundle that does
 * not read state nothing.
 */
import { Bundle, Pivot } from "@sip/contracts"
import { type Classifier, Confront, Probe } from "@sip/pipeline"
import type { StatedDifference } from "@sip/store/campaign-results"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as path from "node:path"

/** What a pack states of one lane's classification: the per-cell classifier its list decides, and each rule's ruling. */
export interface Deltas {
  /** The classifier of one cell, read once off its case context. */
  readonly classifierFor: (context: Classifier.CaseContext) => Classifier.ProbeClassifier
  /** The ruling of the rule `id`, its `why`. */
  readonly whyOf: (id: string) => string
}

/** One probe of a cell and its class on the cell's lane. */
export interface Classified {
  readonly probe: Probe.Probe
  readonly classification: Classifier.Classification
}

type Failure = Readonly<Record<string, unknown>>

/** The recordings of the bundle at `bundle`, by leg, legs in name order; none where it holds none. */
const recordingsOf = (bundle: string) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    const dir = path.join(bundle, "recording")
    const out = new Map<string, ReadonlyArray<Bundle.RecordedMessage>>()
    if (!(yield* fs.exists(dir))) return out
    for (const entry of [...(yield* fs.readDirectory(dir))].sort()) {
      if (!entry.endsWith(".jsonl")) continue
      out.set(entry.slice(0, -".jsonl".length), yield* Bundle.decodeRecording(yield* fs.readFileString(path.join(dir, entry))))
    }
    return out
  })

/**
 * The shape probes of the cell whose bundle is `bundle`, each classified by
 * `deltas`: off its `pivot.json`, `verdict.json` and recordings; `undefined`
 * where one of them does not read.
 */
export const classifiedOf = (deltas: Deltas, bundle: string) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    const pivot = yield* Pivot.parsePivot(yield* fs.readFileString(path.join(bundle, "pivot.json")))
    const verdict = yield* Bundle.decodeRunVerdict(JSON.parse(yield* fs.readFileString(path.join(bundle, "verdict.json"))) as unknown)
    const confronted = Confront.confrontShapes({ pivot, verdict, recordings: yield* recordingsOf(bundle) })
    const classify = deltas.classifierFor(confronted.context)
    return confronted.probes.map(({ probe }): Classified => ({ probe, classification: classify(probe) }))
  }).pipe(Effect.catchCause(() => Effect.succeed(undefined)))

/** The CSeq number a datagram the verdict names arrived with; `undefined` where it states none. */
const arrivedCseqOf = (failure: Failure): number | undefined => {
  const arrived = failure["arrived"]
  const cseq = typeof arrived === "object" && arrived !== null ? (arrived as Record<string, unknown>)["cseq"] : undefined
  return typeof cseq === "number" ? cseq : undefined
}

/** The probes `failure` yields at its own place. */
const answeringOf = (failure: Failure, classified: ReadonlyArray<Classified>): ReadonlyArray<Classified> => {
  const at = (step: unknown, shape?: string) =>
    classified.filter(({ probe }) => probe.kind === "shape" && probe.step === step && (shape === undefined || probe.shapeKind.shape === shape))
  switch (failure["failure"]) {
    case "unmatched-datagram":
      return at(failure["step"])
    case "expect-timed-out":
      return at(failure["step"], "missing-message")
    case "trying-omitted":
      return at(failure["step"], "trying-omitted")
    case "unexpected-datagram":
    case "datagram-after-flow": {
      const cseq = arrivedCseqOf(failure)
      return classified.filter(({ probe }) =>
        probe.kind === "shape" && probe.step === "" && probe.stray !== undefined &&
        probe.stray.leg === failure["leg"] && probe.stray.cseq === cseq
      )
    }
    default:
      return []
  }
}

/**
 * The failures of `failures` the classification states, by their index in the
 * verdict, `taken` (stated otherwise) left out: each as the rule that names
 * it, for that rule's ruling.
 */
export const deltaStatedOf = (
  deltas: Deltas,
  failures: ReadonlyArray<Failure>,
  classified: ReadonlyArray<Classified>,
  taken: ReadonlySet<number>
): ReadonlyMap<number, StatedDifference> => {
  const stated = new Map<number, StatedDifference>()
  for (const [index, failure] of failures.entries()) {
    if (taken.has(index)) continue
    const answering = answeringOf(failure, classified)
    if (answering.length === 0 || !answering.every(({ classification }) => classification.class === "accepted")) continue
    const rule = answering[0]!.classification.rule
    stated.set(index, { difference: rule, reason: deltas.whyOf(rule) })
  }
  return stated
}

/**
 * Each probe of `classified` its lane does not accept, as a line: its
 * signature (the shape, never a value of the capture), its class and the rule
 * that names it where one does.
 */
export const unacceptedLinesOf = (classified: ReadonlyArray<Classified>): ReadonlyArray<string> =>
  classified.flatMap(({ probe, classification }) =>
    classification.class === "accepted"
      ? []
      : [`delta ${Probe.signature(probe)}: ${classification.class}${classification.rule === "" ? "" : ` (${classification.rule})`}`]
  )
