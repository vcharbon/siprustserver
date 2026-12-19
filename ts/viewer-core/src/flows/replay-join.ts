/**
 * A replay's streams joined to the captured ones: each stream of the
 * replayed document (its pivot's `media.streams`) with what became of it in
 * the replay and, through its `observed`, the flows document's stream it was
 * cut from. A stream of the system under test (`sender: sut`) is what the
 * capture shows the system sending, a reference the replay never plays.
 *
 * Instants stay what the report states: milliseconds after the stream's due
 * instant, its start step met plus its offset (a start before the step falls
 * due at it).
 *
 * Nothing the report states is dropped: a stream it names that the replayed
 * document lacks is kept, marked so, with a warning; on a page, a stream no
 * captured row shows is placed apart with why.
 */
import type { FlowsMediaStream } from "./media.ts"
import type { FlowsDocument } from "./parse.ts"
import { type ReplayMedia, type ReplayStream, startMs } from "./replay-media.ts"

/** Where a stream of the replayed document sits in the flows document. */
export interface ObservedAt {
  readonly group: number
  readonly stream: number
}

/** What became of one stream of the replayed document. */
export type ReplayOutcome =
  | { readonly kind: "judged"; readonly figures: ReplayStream }
  | { readonly kind: "not-played"; readonly why: string }
  | { readonly kind: "ended-before-due" }
  | { readonly kind: "reference" }
  | { readonly kind: "unaccounted"; readonly outcomes: number }
  | { readonly kind: "none" }

/** One stream of the replayed document, with its outcome. */
export interface ReplayedStream {
  /** Its index in the document's `media.streams`. */
  readonly index: number
  readonly leg: string
  readonly sender: "peer" | "sut"
  /** False for a stream the report states and the replayed document lacks: it is joined to no captured stream. */
  readonly inDocument: boolean
  readonly observed: ObservedAt | undefined
  /** Its start's offset from its start step, in microseconds. */
  readonly afterUs: number
  /** The step its start counts from; undefined where the document states none. */
  readonly startStep: string | undefined
  readonly outcome: ReplayOutcome
}

const record = (value: unknown): Record<string, unknown> | undefined =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined

const int = (value: unknown): number | undefined => (typeof value === "number" && Number.isFinite(value) ? value : undefined)

const observedOf = (value: unknown): ObservedAt | undefined => {
  const entry = record(value)
  const group = int(entry?.["group"])
  const stream = int(entry?.["stream"])
  return group === undefined || stream === undefined ? undefined : { group, stream }
}

const outcomeOf = (index: number, sender: "peer" | "sut", media: ReplayMedia): ReplayOutcome => {
  if (sender === "sut") return { kind: "reference" }
  const unaccounted = media.unaccounted.find((one) => one.stream === index)
  if (unaccounted !== undefined) return { kind: "unaccounted", outcomes: unaccounted.outcomes }
  const figures = media.streams.find((one) => one.stream === index)
  if (figures !== undefined) return { kind: "judged", figures }
  const unplayed = media.legs.flatMap((leg) => leg.unplayed).find((one) => one.stream === index)
  if (unplayed !== undefined) return { kind: "not-played", why: unplayed.why }
  if (media.legs.some((leg) => leg.endedBefore.includes(index))) return { kind: "ended-before-due" }
  return { kind: "none" }
}

/** Each stream index `media` states an outcome for, with the leg that played it. */
const reportedLegs = (media: ReplayMedia): ReadonlyMap<number, string> => {
  const legs = new Map<number, string>()
  const note = (stream: number, leg: string) => {
    if (!legs.has(stream)) legs.set(stream, leg)
  }
  for (const one of media.unaccounted) note(one.stream, one.leg)
  for (const one of media.streams) note(one.stream, one.fromLeg)
  for (const leg of media.legs) {
    for (const one of leg.unplayed) note(one.stream, leg.leg)
    for (const one of leg.endedBefore) note(one, leg.leg)
  }
  return legs
}

const documented = (index: number, leg: string, sender: "peer" | "sut", entry: Record<string, unknown> | undefined, media: ReplayMedia): ReplayedStream => {
  const start = record(entry?.["start"])
  const step = start?.["step"]
  return {
    index,
    leg,
    sender,
    inDocument: true,
    observed: observedOf(entry?.["observed"]),
    afterUs: int(start?.["after_us"]) ?? 0,
    startStep: typeof step === "string" ? step : undefined,
    outcome: outcomeOf(index, sender, media)
  }
}

/**
 * Each stream of `pivot`'s media (the replayed document) with its outcome in
 * `media`, then each stream `media` states that the document lacks, in index
 * order; a document stream lacking its leg or sender is left out with a
 * warning, and a stream the document lacks is kept with one.
 */
export const replayedStreams = (pivot: unknown, media: ReplayMedia, warnings: string[]): readonly ReplayedStream[] => {
  const streams = record(record(pivot)?.["media"])?.["streams"]
  const listed = Array.isArray(streams) ? streams : []
  const kept = listed.flatMap((value, index): ReplayedStream[] => {
    const entry = record(value)
    const leg = entry?.["leg"]
    const sender = entry?.["sender"]
    if (typeof leg !== "string" || (sender !== "peer" && sender !== "sut")) {
      warnings.push(`pivot media stream ${index}: no leg or sender`)
      return []
    }
    return [documented(index, leg, sender, entry, media)]
  })
  const known = new Set(kept.map((one) => one.index))
  const lacking = [...reportedLegs(media)]
    .filter(([index]) => !known.has(index))
    .sort(([a], [b]) => a - b)
  if (!Array.isArray(streams) && lacking.length > 0) {
    warnings.push(`pivot.json: no media streams, so none of the report's ${lacking.length} streams is joined to the capture`)
  } else {
    for (const [index] of lacking) warnings.push(`media.json stream ${index}: the replayed document states no stream ${index}`)
  }
  const orphans = lacking.map(([index, leg]): ReplayedStream => ({
    index,
    leg,
    sender: "peer",
    inDocument: false,
    observed: undefined,
    afterUs: 0,
    startStep: undefined,
    outcome: outcomeOf(index, "peer", media)
  }))
  return [...kept, ...orphans].sort((a, b) => a.index - b.index)
}

/** The replayed stream cut from the flows document's stream `stream` of group `group`: of several, the first. */
export const replayedOf = (
  replayed: readonly ReplayedStream[],
  group: number,
  stream: number
): ReplayedStream | undefined =>
  replayed.find((one) => one.observed?.group === group && one.observed.stream === stream)

/** A replayed stream no captured row on the page shows, and why. */
export interface PlacedApart {
  readonly replayed: ReplayedStream
  readonly why: string
}

/** Where a replay's streams sit on a page that shows the calls `shown` of a capture. */
export interface ReplayPlacement {
  /** The streams a captured stream's row shows, by index: each the {@link replayedOf} of the stream it was cut from. */
  readonly above: ReadonlySet<number>
  /** Every other stream, in index order. */
  readonly apart: readonly PlacedApart[]
}

const apartWhy = (
  document: Pick<FlowsDocument, "groups">,
  shown: ReadonlySet<number>,
  replayed: readonly ReplayedStream[],
  one: ReplayedStream
): string | undefined => {
  if (!one.inDocument) return "the replayed document states no such stream"
  const observed = one.observed
  if (observed === undefined) return "not in the capture"
  if (!shown.has(observed.group)) return `cut from call ${observed.group}, not on the page`
  const captured = document.groups[observed.group]?.media?.streams.some((stream) => stream.index === observed.stream)
  if (captured !== true) return `the capture shows no stream ${observed.stream} in call ${observed.group}`
  const first = replayedOf(replayed, observed.group, observed.stream)
  return first === undefined || first.index === one.index
    ? undefined
    : `cut from stream ${observed.stream} of call ${observed.group}, shown there with stream ${first.index}`
}

/**
 * Each stream of `replayed` placed on a page showing the calls `shown` of
 * `document`: under the captured stream it was cut from, or apart with why.
 */
export const replayPlacement = (
  document: Pick<FlowsDocument, "groups">,
  shown: readonly number[],
  replayed: readonly ReplayedStream[]
): ReplayPlacement => {
  const calls = new Set(shown)
  const above = new Set<number>()
  const apart: PlacedApart[] = []
  for (const one of replayed) {
    const why = apartWhy(document, calls, replayed, one)
    if (why === undefined) above.add(one.index)
    else apart.push({ replayed: one, why })
  }
  return { above, apart }
}

/** A stream's due instant on the clock of `stepUs`, its start step's instant: the step plus the offset, a negative one falling due at the step. */
export const dueAfterStepUs = (stepUs: number, replayed: Pick<ReplayedStream, "afterUs">): number =>
  stepUs + Math.max(replayed.afterUs, 0)

/**
 * A stream's due instant on the capture's clock, in microseconds after its
 * group's `t0_us`: its start step's instant (its first packet less its
 * offset) plus the offset, a negative one falling due at the step.
 */
export const dueUs = (captured: Pick<FlowsMediaStream, "firstUs">, replayed: Pick<ReplayedStream, "afterUs">): number =>
  dueAfterStepUs(captured.firstUs - replayed.afterUs, replayed)

/** A stream's captured figures against its replayed ones; `missing` names the side it is absent from. */
export interface StreamDifference {
  readonly missing: "replay" | "capture" | undefined
  /** The capture's packets, the replay's sent and heard, and heard less captured. */
  readonly capturedPackets: number | undefined
  readonly sent: number | undefined
  readonly heard: number | undefined
  readonly heardLessCaptured: number | undefined
  /** What the replay's listener missed at its start, in ms. */
  readonly startMs: number | undefined
  /** The capture's lost packets (its numbering's gaps), the replay's loss after its start in ms. */
  readonly capturedLost: number | undefined
  readonly lostMs: number | undefined
}

/**
 * What differs between `captured` and `replayed`: a stream missing on one
 * side, else each side's figures; a stream the replay plays neither way (a
 * reference, not played, ended before due) is missing from the replay.
 */
export const streamDifference = (
  captured: Pick<FlowsMediaStream, "packets" | "lost"> | undefined,
  replayed: ReplayedStream | undefined
): StreamDifference => {
  const figures = replayed?.outcome.kind === "judged" ? replayed.outcome.figures : undefined
  return {
    missing: captured === undefined ? "capture" : figures === undefined ? "replay" : undefined,
    capturedPackets: captured?.packets,
    sent: figures?.sent,
    heard: figures?.heard,
    heardLessCaptured: figures === undefined || captured === undefined ? undefined : figures.heard - captured.packets,
    startMs: figures === undefined ? undefined : startMs(figures),
    capturedLost: captured?.lost,
    lostMs: figures?.lostMs
  }
}
