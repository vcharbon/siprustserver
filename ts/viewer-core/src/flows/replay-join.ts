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
 */
import type { FlowsMediaStream } from "./media.ts"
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
  readonly observed: ObservedAt | undefined
  /** Its start's offset from its start step, in microseconds. */
  readonly afterUs: number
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

/**
 * Each stream of `pivot`'s media (the replayed document) with its outcome in
 * `media`; a stream lacking its leg or sender is left out with a warning.
 */
export const replayedStreams = (pivot: unknown, media: ReplayMedia, warnings: string[]): readonly ReplayedStream[] => {
  const streams = record(record(pivot)?.["media"])?.["streams"]
  if (!Array.isArray(streams)) return []
  return streams.flatMap((value, index) => {
    const entry = record(value)
    const leg = entry?.["leg"]
    const sender = entry?.["sender"]
    if (typeof leg !== "string" || (sender !== "peer" && sender !== "sut")) {
      warnings.push(`pivot media stream ${index}: no leg or sender`)
      return []
    }
    return [{
      index,
      leg,
      sender,
      observed: observedOf(entry?.["observed"]),
      afterUs: int(record(entry?.["start"])?.["after_us"]) ?? 0,
      outcome: outcomeOf(index, sender, media)
    }]
  })
}

/** The replayed stream cut from the flows document's stream `stream` of group `group`. */
export const replayedOf = (
  replayed: readonly ReplayedStream[],
  group: number,
  stream: number
): ReplayedStream | undefined =>
  replayed.find((one) => one.observed?.group === group && one.observed.stream === stream)

/**
 * A stream's due instant on the capture's clock, in microseconds after its
 * group's `t0_us`: its start step's instant (its first packet less its
 * offset) plus the offset, a negative one falling due at the step.
 */
export const dueUs = (captured: Pick<FlowsMediaStream, "firstUs">, replayed: Pick<ReplayedStream, "afterUs">): number =>
  captured.firstUs - replayed.afterUs + Math.max(replayed.afterUs, 0)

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
