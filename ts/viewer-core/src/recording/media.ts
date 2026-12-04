/**
 * A run's streams on its recording ladder, on the run's own clock: each
 * stream an endpoint played, its report's figures joined to the document's
 * stream, between its sender's lane and the system's, then between the
 * system's and its listener's.
 *
 * A stream's due instant is the recorded row of its start step plus its
 * start's offset (a negative one falling due at the step); the report's
 * instants count from it. Its rows: `RTP start` and `RTP stop` from the
 * sender to the system, `first heard` and `last heard` from the system to the
 * listener, or `never played` at its due instant. Its bars: one beside the
 * sender's lane from its start to its stop, one beside the listener's lane
 * from its first heard to its last heard, else to its stop. A row the report
 * states no instant for is not drawn, nor any of a stream whose start step
 * has no recorded row: nothing is guessed.
 */
import {
  type FlowsMediaBar,
  type FlowsMediaLayout,
  type FlowsMediaRow,
  type FlowsMediaRowKind,
  MEDIA_BAR
} from "../flows/media-layout.ts"
import { dueAfterStepUs, type ReplayedStream } from "../flows/replay-join.ts"
import { type ReplayBand, replayTone, type ReplayStream, startMs } from "../flows/replay-media.ts"
import type { RecordedMessage } from "./parse.ts"

/** The key a run's streams are drawn by (`fv-media-set-run`). */
export const RUN_MEDIA_SET = "run"

/** Where the run's lanes stand. */
export interface RunMediaLanes {
  /** The x of the lane of the actor whose leg is `leg`; undefined where the ladder draws none. */
  readonly ofLeg: (leg: string) => number | undefined
  readonly sutX: number
}

/** One row of a stream before the ladder gives it a height. */
export interface RunMediaEvent {
  readonly streamId: string
  readonly stream: number
  readonly kind: FlowsMediaRowKind
  /** Microseconds from the run's start, as the recording's rows count. */
  readonly atUs: number
  readonly x1: number
  readonly x2: number
  readonly label: string
  readonly sublabel: string
  readonly tone: ReplayBand
}

/** A stream's time beside one lane, from one of its events to another (their indices in the plan's events). */
export interface RunMediaSpan {
  readonly streamId: string
  readonly laneX: number
  /** The side of the lane its bar stands on: away from the system's lane. */
  readonly side: "left" | "right"
  readonly from: number
  readonly to: number
  readonly tone: ReplayBand
}

export interface RunMediaPlan {
  /** By instant, then start, never played, first heard, stop, last heard, then by stream. */
  readonly events: readonly RunMediaEvent[]
  readonly spans: readonly RunMediaSpan[]
  readonly warnings: readonly string[]
}

const KIND_ORDER: Readonly<Partial<Record<FlowsMediaRowKind, number>>> = {
  start: 0,
  unplayed: 1,
  "first-heard": 2,
  stop: 3,
  "last-heard": 4
}

/** The instant each step was first recorded at. */
const stepInstants = (messages: readonly RecordedMessage[]): ReadonlyMap<string, number> => {
  const instants = new Map<string, number>()
  for (const message of messages) {
    if (message.stepId !== undefined && !instants.has(message.stepId)) instants.set(message.stepId, message.atUs)
  }
  return instants
}

interface Lane {
  readonly x: number
  readonly side: "left" | "right"
}

interface Drafted {
  readonly events: readonly RunMediaEvent[]
  readonly spans: ReadonlyArray<{ readonly lane: Lane; readonly from: RunMediaEvent; readonly to: RunMediaEvent }>
}

const listenerText = (figures: ReplayStream): string =>
  figures.toLeg !== undefined ? figures.toLeg : figures.listened ? "heard by none" : "no listener"

const heardText = (figures: ReplayStream): string =>
  [
    `${figures.heard} of ${figures.counted} heard`,
    figures.unheard ? "unheard" : undefined,
    `lost ${figures.lostMs} ms`,
    figures.lost
  ].filter((part) => part !== undefined).join(" · ")

/** The rows and bars of one judged stream, due at `dueAtUs`, from `sender`'s lane through `sutX` to `listener`'s. */
const drafted = (figures: ReplayStream, dueAtUs: number, sender: Lane, listener: Lane | undefined, sutX: number): Drafted => {
  const streamId = `${RUN_MEDIA_SET}:s${figures.stream}`
  const tone = replayTone(figures)
  const row = (
    kind: FlowsMediaRowKind,
    ms: number | undefined,
    toListener: boolean,
    label: string,
    sublabel: string
  ): RunMediaEvent | undefined => {
    if (ms === undefined || (toListener && listener === undefined)) return undefined
    const x1 = toListener ? sutX : sender.x
    const x2 = toListener ? listener?.x ?? sutX : sutX
    return { streamId, stream: figures.stream, kind, atUs: dueAtUs + ms * 1000, x1, x2, label, sublabel, tone }
  }
  if (!figures.played) {
    const never = row(
      "unplayed",
      0,
      false,
      "never played",
      `stream ${figures.stream} · leg ${figures.fromLeg} · owed ${figures.waitedMs} ms · ${figures.cut}`
    )
    return { events: never === undefined ? [] : [never], spans: [] }
  }
  const start = row(
    "start",
    figures.firstSentMs,
    false,
    "RTP start",
    [
      `stream ${figures.stream}`,
      `leg ${figures.fromLeg} → ${listenerText(figures)}`,
      figures.waitedMs > 0 ? `waited ${figures.waitedMs} ms` : undefined,
      `${figures.sent} pkt sent`
    ].filter((part) => part !== undefined).join(" · ")
  )
  const firstHeard = row(
    "first-heard",
    figures.firstHeardMs,
    true,
    "first heard",
    `cut ${figures.cutMs} ms · missed ${startMs(figures)} ms · ${figures.cut}`
  )
  const stop = row(
    "stop",
    figures.lastSentMs === figures.firstSentMs ? undefined : figures.lastSentMs,
    false,
    "RTP stop",
    `${figures.sent} pkt sent · ${heardText(figures)}`
  )
  const lastHeard = row(
    "last-heard",
    figures.lastHeardMs === figures.firstHeardMs ? undefined : figures.lastHeardMs,
    true,
    "last heard",
    heardText(figures)
  )
  const sentFrom = start ?? stop
  const sentTo = stop ?? start
  const heardTo = lastHeard ?? (stop !== undefined && firstHeard !== undefined && stop.atUs > firstHeard.atUs ? stop : firstHeard)
  return {
    events: [start, firstHeard, stop, lastHeard].filter((event) => event !== undefined),
    spans: [
      ...(sentFrom === undefined || sentTo === undefined ? [] : [{ lane: sender, from: sentFrom, to: sentTo }]),
      ...(firstHeard === undefined || heardTo === undefined || listener === undefined
        ? []
        : [{ lane: listener, from: firstHeard, to: heardTo }])
    ]
  }
}

/**
 * The rows and bars of `streams` (the document's streams joined to the
 * report) against `messages` (the recording, in arrival order): a judged
 * stream of a peer whose sender has a lane and whose start step a row
 * records. A stream left out for its lane or its step says so in a warning.
 */
export const runMediaPlan = (
  messages: readonly RecordedMessage[],
  streams: readonly ReplayedStream[],
  lanes: RunMediaLanes
): RunMediaPlan => {
  const warnings: string[] = []
  const instants = stepInstants(messages)
  const laneOf = (leg: string): Lane | undefined => {
    const x = lanes.ofLeg(leg)
    return x === undefined ? undefined : { x, side: x < lanes.sutX ? "left" : "right" }
  }
  const drafts = streams.flatMap((one): Drafted[] => {
    if (one.sender !== "peer" || one.outcome.kind !== "judged") return []
    const figures = one.outcome.figures
    const stepUs = one.startStep === undefined ? undefined : instants.get(one.startStep)
    if (stepUs === undefined) {
      warnings.push(`stream ${one.index}: no recorded row of its start step ${one.startStep ?? "(none stated)"}, not drawn`)
      return []
    }
    const sender = laneOf(figures.fromLeg)
    if (sender === undefined) {
      warnings.push(`stream ${one.index}: leg ${figures.fromLeg} has no lane, not drawn`)
      return []
    }
    const listener = figures.toLeg === undefined ? undefined : laneOf(figures.toLeg)
    if (figures.toLeg !== undefined && listener === undefined) {
      warnings.push(`stream ${one.index}: its listener's leg ${figures.toLeg} has no lane, its hearing not drawn`)
    }
    return [drafted(figures, dueAfterStepUs(stepUs, one), sender, listener, lanes.sutX)]
  })
  const events = drafts
    .flatMap((draft) => draft.events)
    .sort((left, right) =>
      left.atUs - right.atUs || (KIND_ORDER[left.kind] ?? 0) - (KIND_ORDER[right.kind] ?? 0) || left.stream - right.stream
    )
  const spans = drafts.flatMap((draft) =>
    draft.spans.map((span): RunMediaSpan => ({
      streamId: span.from.streamId,
      laneX: span.lane.x,
      side: span.lane.side,
      from: events.indexOf(span.from),
      to: events.indexOf(span.to),
      tone: span.from.tone
    }))
  )
  return { events, spans, warnings }
}

/**
 * Gives each event its row height and each span its bar: beside its lane,
 * away from the system's, in the first column of that side of the lane
 * free over its whole height, so streams one after the other share one.
 */
export const drawRunMedia = (plan: RunMediaPlan, yOfEvent: (index: number) => number): FlowsMediaLayout => {
  const rows: FlowsMediaRow[] = plan.events.map((event, index) => ({
    id: `${event.streamId}:${event.kind}`,
    streamId: event.streamId,
    setKey: RUN_MEDIA_SET,
    kind: event.kind,
    y: yOfEvent(index),
    x1: event.x1,
    x2: event.x2,
    atMs: event.atUs / 1000,
    label: event.label,
    sublabel: event.sublabel,
    tone: event.tone
  }))
  const placed = plan.spans
    .map((span) => ({
      span,
      y1: (rows[span.from]?.y ?? 0) - MEDIA_BAR.overhang,
      y2: (rows[span.to]?.y ?? 0) + MEDIA_BAR.overhang
    }))
    .sort((left, right) => left.y1 - right.y1)
  const columns = new Map<string, number[]>()
  const step = MEDIA_BAR.width + MEDIA_BAR.spacing
  const bars: FlowsMediaBar[] = placed.map(({ span, y1, y2 }) => {
    const key = `${span.laneX}:${span.side}`
    const ends = columns.get(key) ?? []
    columns.set(key, ends)
    const free = ends.findIndex((end) => end + MEDIA_BAR.spacing <= y1)
    const column = free === -1 ? ends.length : free
    ends[column] = y2
    return {
      streamId: span.streamId,
      setKey: RUN_MEDIA_SET,
      x: span.side === "right"
        ? span.laneX + 4 + column * step
        : span.laneX - 4 - MEDIA_BAR.width - column * step,
      y1,
      y2,
      tone: span.tone
    }
  })
  return { rows, bars, placements: [], unplacedX: undefined }
}
