/**
 * A campaign cell's differences classified by delta rules (ADR-0062), where
 * the pack names a classifier and the cell's lane its list (ADR-0060
 * appendix §8). The cell's bundle is confronted for its shapes alone
 * (`@sip/pipeline` `confrontShapes`): a campaign cell names no flows document,
 * so no header probe arises, and its bodies stay the interpreter's to judge.
 * Each probe is classified by the lane's list.
 *
 * The classification explains the verdict's failures; it never judges the
 * cell. A failure of a kind the confrontation reads as a shape is stated as
 * the rule that names it where the probes at its place (its step, or the leg
 * and CSeq of a datagram no step claimed) are one or more, each `accepted` by
 * the lane's list. A failure no probe answers, one a probe of another class
 * answers, and a bundle that does not read state nothing. A probe the list
 * does not accept shows on an informative line and decides nothing.
 */
import { Bundle, Pivot, Verification } from "@sip/contracts"
import { type Classifier, Confront, Probe } from "@sip/pipeline"
import type { StatedDifference } from "@sip/store/campaign-results"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as path from "node:path"

/** The lane list that decides a lane's classification: its own file, and whether it is the pack's or one beside the lane's file. */
export interface DeltaList {
  readonly file: string
  readonly pack: boolean
}

/** What a pack states of one lane's classification: the per-cell classifier its list decides, each rule's ruling, and the list. */
export interface Deltas {
  /** The classifier of one cell, read once off its case context. */
  readonly classifierFor: (context: Classifier.CaseContext) => Classifier.ProbeClassifier
  /** The ruling of the rule `id`, its `why`. */
  readonly whyOf: (id: string) => string
  readonly list: DeltaList
}

/** The rig's informative line naming the probes of a cell its lane's list does not accept. */
export const DELTAS = "deltas"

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

/** The probes at the place of `failure`: every probe at its step, or the strays of its leg and CSeq; none for a failure no shape reads. */
const answeringOf = (failure: Failure, classified: ReadonlyArray<Classified>): ReadonlyArray<Classified> => {
  switch (failure["failure"]) {
    case "unmatched-datagram":
    case "expect-timed-out":
    case "trying-omitted":
      return classified.filter(({ probe }) => probe.step !== "" && probe.step === failure["step"])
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
 * The informative line naming each probe of `classified` the list `list` does
 * not accept, by its signature (the shape, never a value of the capture), its
 * class and the rule that names it where one does; none where it accepts
 * every probe. It decides nothing: the verdict's failures do.
 */
export const unacceptedLineOf = (classified: ReadonlyArray<Classified>, list: DeltaList): Verification.Verification | undefined => {
  const unaccepted = classified.filter(({ classification }) => classification.class !== "accepted")
  if (unaccepted.length === 0) return undefined
  const each = unaccepted.map(({ probe, classification }) =>
    `${Probe.signature(probe)}: ${classification.class}${classification.rule === "" ? "" : ` (${classification.rule})`}`
  )
  return {
    name: DELTAS,
    source: Verification.BASE_SOURCES.rig,
    answer: "pass",
    message: `${unaccepted.length} probe(s) the lane list ${listOf(list)} does not accept, deciding nothing: ${each.join("; ")}`,
    detail: { probes: unaccepted.length, list: list.file, pack: list.pack },
    informative: true
  }
}

/** The list `list` as a line names it: its file, and whose it is. */
export const listOf = (list: DeltaList): string => `${list.file} (${list.pack ? "the pack's" : "beside the lane's file"})`
