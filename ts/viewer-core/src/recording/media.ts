/**
 * A run's streams on its recording ladder, on the run's own clock: each
 * stream an endpoint was to play, its report's figures joined to the
 * document's stream, between its sender's lane and the system's, then between
 * the system's and its listener's.
 *
 * A stream's due instant is the first recorded row of its start step plus its
 * start's offset (a negative one falling due at the step); the report's
 * instants count from it. A stream that played: `RTP start` and `RTP stop`
 * from the sender to the system, `first heard` and `last heard` from the
 * system to the listener; one that sent nothing (never played, every packet
 * withheld, set aside by its plan, its leg ended before it was due): one row
 * at its due instant saying which. Its bars: a filled one beside the sender's
 * lane from its start to its stop, a hollow one beside the listener's from
 * its first heard to its last heard. A row the report states no instant for is
 * not drawn, nor a bar to it, nor any of a stream whose start step has no
 * recorded row: nothing is guessed.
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

/** The id the rows and bars of the run's stream `index` are drawn by; a row's id is it, a colon and the row's kind. */
export const runStreamId = (index: number): string => `${RUN_MEDIA_SET}:s${index}`

/** The characters a sublabel holds at most: a lane's width of the ladder's small type. */
export const RUN_MEDIA_SUBLABEL_CHARS = 52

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
  /** The stream's figures in full. */
  readonly title: string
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
  /** The time its listener heard it; else the time it was sent. */
  readonly heard: boolean
}

export interface RunMediaPlan {
  /** By instant; at one instant a stop before a start, so a stream handing over to another reads in order. */
  readonly events: readonly RunMediaEvent[]
  readonly spans: readonly RunMediaSpan[]
  readonly warnings: readonly string[]
}

const KIND_ORDER: Readonly<Partial<Record<FlowsMediaRowKind, number>>> = {
  stop: 0,
  "last-heard": 1,
  start: 2,
  unplayed: 3,
  "first-heard": 4
}

/** The instant each step was first recorded at. */
export const stepInstants = (messages: readonly RecordedMessage[]): ReadonlyMap<string, number> => {
  const instants = new Map<string, number>()
  for (const message of messages) {
    if (message.stepId !== undefined && !instants.has(message.stepId)) instants.set(message.stepId, message.atUs)
  }
  return instants
}

/**
 * `stream`'s due instant on the run's clock: the first recorded row of its
 * start step (`instants`, as {@link stepInstants} reads them) plus its
 * start's offset; undefined where no row records that step.
 */
export const runDueUs = (
  instants: ReadonlyMap<string, number>,
  stream: Pick<ReplayedStream, "startStep" | "afterUs">
): number | undefined => {
  const stepUs = stream.startStep === undefined ? undefined : instants.get(stream.startStep)
  return stepUs === undefined ? undefined : dueAfterStepUs(stepUs, stream)
}

interface Lane {
  readonly x: number
  readonly side: "left" | "right"
}

interface Drafted {
  readonly events: readonly RunMediaEvent[]
  readonly spans: ReadonlyArray<
    { readonly lane: Lane; readonly from: RunMediaEvent; readonly to: RunMediaEvent; readonly heard: boolean }
  >
}

const NO_DRAFT: Drafted = { events: [], spans: [] }

const joined = (parts: ReadonlyArray<string | undefined>): string =>
  parts.filter((part) => part !== undefined).join(" · ")

/** A band's word, said only where it is not normal: the colour says normal. */
const bandWord = (band: ReplayBand): string | undefined => (band === "normal" ? undefined : band)

/** `text` cut to `chars`, an ellipsis ending what was cut. */
const fitted = (text: string, chars: number): string =>
  text.length <= chars ? text : `${text.slice(0, Math.max(chars - 1, 0))}…`

const listenerText = (figures: ReplayStream): string =>
  figures.toLeg !== undefined ? `leg ${figures.toLeg}` : figures.listened ? "heard by none" : "no listener"

/** The stream's figures in full, as the report states them. */
const fullText = (figures: ReplayStream, step: string): string =>
  [
    `stream ${figures.stream}, leg ${figures.fromLeg} to ${listenerText(figures)}`,
    `due at ${step}`,
    figures.played ? undefined : "never played",
    `${figures.sent} sent, ${figures.counted} counted, ${figures.heard} heard, ${figures.withheld} withheld`,
    `waited ${figures.waitedMs} ms, cut ${figures.cutMs} ms, missed at start ${startMs(figures)} ms (${figures.cut})`,
    `lost ${figures.lostMs} ms (${figures.lost})`
  ].filter((part) => part !== undefined).join("; ")

interface Drafting {
  readonly streamId: string
  readonly stream: number
  readonly dueAtUs: number
  readonly sender: Lane
  readonly sutX: number
  readonly tone: ReplayBand
  readonly title: string
}

/** One row of the stream `on` drafts, `ms` after its due instant, from its sender to the system or the system to `listener`. */
const rowOf = (
  on: Drafting,
  kind: FlowsMediaRowKind,
  ms: number | undefined,
  listener: Lane | undefined | false,
  label: string,
  sublabel: string
): RunMediaEvent | undefined => {
  if (ms === undefined || listener === undefined) return undefined
  const x1 = listener === false ? on.sender.x : on.sutX
  const x2 = listener === false ? on.sutX : listener.x
  return {
    streamId: on.streamId,
    stream: on.stream,
    kind,
    atUs: on.dueAtUs + ms * 1000,
    x1,
    x2,
    label,
    sublabel: fitted(sublabel, RUN_MEDIA_SUBLABEL_CHARS),
    tone: on.tone,
    title: on.title
  }
}

/** The one row of a stream that sent nothing, at its due instant. */
const nothingSent = (on: Drafting, label: string, sublabel: string): Drafted => {
  const row = rowOf(on, "unplayed", 0, false, `${label} · stream ${on.stream}`, sublabel)
  return row === undefined ? NO_DRAFT : { events: [row], spans: [] }
}

/** The rows and bars of one judged stream, drafted `on` its due instant, its start step `step`, toward `listener`. */
const judgedDraft = (figures: ReplayStream, on: Drafting, step: string, listener: Lane | undefined): Drafted => {
  const withheld = figures.withheld > 0 ? `withheld ${figures.withheld}` : undefined
  if (!figures.played) {
    return nothingSent(on, "never played", joined([`leg ${figures.fromLeg}`, `owed ${figures.waitedMs} ms`, bandWord(figures.cut)]))
  }
  if (figures.sent === 0) {
    return nothingSent(on, "nothing sent", joined([`leg ${figures.fromLeg}`, withheld ?? `${figures.sent} sent`]))
  }
  const late = figures.firstSentMs !== undefined && figures.firstSentMs > figures.ptimeMs
  const start = rowOf(
    on,
    "start",
    figures.firstSentMs,
    false,
    `RTP start · stream ${figures.stream}`,
    joined([
      figures.toLeg === undefined ? `leg ${figures.fromLeg}` : `leg ${figures.fromLeg} → ${figures.toLeg}`,
      late ? `due at ${step}` : undefined,
      figures.waitedMs > 0 ? `waited ${figures.waitedMs} ms` : undefined,
      withheld
    ])
  )
  const firstHeard = rowOf(
    on,
    "first-heard",
    figures.firstHeardMs,
    listener,
    joined(["first heard", bandWord(figures.cut)]),
    joined([`cut ${figures.cutMs} ms`, startMs(figures) === figures.cutMs ? undefined : `missed ${startMs(figures)} ms`])
  )
  const heard = figures.toLeg === undefined ? listenerText(figures) : `${figures.heard} heard · lost ${figures.lostMs} ms`
  const stop = rowOf(
    on,
    "stop",
    figures.lastSentMs === figures.firstSentMs ? undefined : figures.lastSentMs,
    false,
    joined(["RTP stop", figures.unheard ? "unheard" : bandWord(figures.lost)]),
    joined([`${figures.sent} sent`, heard, withheld])
  )
  const lastHeard = rowOf(
    on,
    "last-heard",
    figures.lastHeardMs === figures.firstHeardMs ? undefined : figures.lastHeardMs,
    listener,
    joined(["last heard", bandWord(figures.lost)]),
    heard
  )
  const sentFrom = start ?? stop
  const sentTo = stop ?? start
  const heardTo = figures.lastHeardMs === undefined ? undefined : lastHeard ?? firstHeard
  return {
    events: [start, firstHeard, stop, lastHeard].filter((event) => event !== undefined),
    spans: [
      ...(sentFrom === undefined || sentTo === undefined
        ? []
        : [{ lane: on.sender, from: sentFrom, to: sentTo, heard: false }]),
      ...(firstHeard === undefined || heardTo === undefined || listener === undefined
        ? []
        : [{ lane: listener, from: firstHeard, to: heardTo, heard: true }])
    ]
  }
}

/**
 * The rows and bars of `streams` (the document's streams joined to the
 * report) against `messages` (the recording, in arrival order): each stream
 * of a peer whose sender has a lane and whose start step a row records. A
 * stream left out for its lane, its step or the report's silence on it says
 * so in a warning.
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
    if (one.sender !== "peer") return []
    const { outcome } = one
    if (outcome.kind === "none" || outcome.kind === "unaccounted") {
      const outcomes = outcome.kind === "none" ? "no outcome" : `${outcome.outcomes} outcomes`
      warnings.push(`stream ${one.index}: the report states ${outcomes} of it, not drawn`)
      return []
    }
    const dueAtUs = runDueUs(instants, one)
    if (one.startStep === undefined || dueAtUs === undefined) {
      warnings.push(`stream ${one.index}: no recorded row of its start step ${one.startStep ?? "(none stated)"}, not drawn`)
      return []
    }
    const fromLeg = outcome.kind === "judged" ? outcome.figures.fromLeg : one.leg
    const sender = laneOf(fromLeg)
    if (sender === undefined) {
      warnings.push(`stream ${one.index}: leg ${fromLeg} has no lane, not drawn`)
      return []
    }
    const streamId = runStreamId(one.index)
    if (outcome.kind !== "judged") {
      const why = outcome.kind === "not-played"
        ? outcome.why
        : outcome.kind === "ended-before-due"
        ? "leg ended before it was due"
        : "a reference stream of the system"
      const title = `stream ${one.index}, leg ${one.leg}: due at ${one.startStep}; not played: ${why}`
      const on = { streamId, stream: one.index, dueAtUs, sender, sutX: lanes.sutX, tone: "normal" as const, title }
      return [nothingSent(on, "not played", joined([`leg ${one.leg}`, why]))]
    }
    const figures = outcome.figures
    const listener = figures.toLeg === undefined ? undefined : laneOf(figures.toLeg)
    if (figures.toLeg !== undefined && listener === undefined) {
      warnings.push(`stream ${one.index}: its listener's leg ${figures.toLeg} has no lane, its hearing not drawn`)
    }
    const on: Drafting = {
      streamId,
      stream: figures.stream,
      dueAtUs,
      sender,
      sutX: lanes.sutX,
      tone: replayTone(figures),
      title: fullText(figures, one.startStep)
    }
    return [judgedDraft(figures, on, one.startStep, listener)]
  })
  const events = drafts
    .flatMap((draft) => draft.events)
    .sort((left, right) =>
      left.atUs - right.atUs || (KIND_ORDER[left.kind] ?? 0) - (KIND_ORDER[right.kind] ?? 0) || left.stream - right.stream
    )
  const spans = drafts.flatMap((draft) =>
    draft.spans.flatMap((span): RunMediaSpan[] => {
      if (span.to.atUs < span.from.atUs) {
        warnings.push(`stream ${span.from.stream}: its ${span.to.kind} precedes its ${span.from.kind}, that bar not drawn`)
        return []
      }
      return [{
        streamId: span.from.streamId,
        laneX: span.lane.x,
        side: span.lane.side,
        from: events.indexOf(span.from),
        to: events.indexOf(span.to),
        tone: span.from.tone,
        heard: span.heard
      }]
    })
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
    tone: event.tone,
    title: event.title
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
      tone: span.tone,
      heard: span.heard
    }
  })
  return { rows, bars, placements: [], unplacedX: undefined }
}
