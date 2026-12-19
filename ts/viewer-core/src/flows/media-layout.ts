/**
 * A call's streams on the source ladder, on the ladder's own time: each event
 * of a stream (its start, a payload type it turns to, an RFC 4733 event, a gap,
 * its stop) is a row in capture-time order among the messages, an arrow from
 * its sender's socket to its taker's, and the rows of one stream are joined by
 * one bar beside its sender's lane.
 *
 * A stream's sockets are the SIP sockets of its hop's dialog ends, read off its
 * description's author and the hop's initial INVITE: an RTP address is no
 * lifeline. A stream whose hop shows no initial INVITE has no end to stand on
 * and is drawn in a column of its own, never on a guessed lane.
 *
 * The streams come in sets, each with its own instant zero on the ladder's
 * clock, so another set (a replay's) stands beside the capture's. A set's
 * stream either is drawn by its own figures (the capture's) or states the
 * rows it is drawn by and its tone (a replay's, on a captured stream's lanes).
 */
import { type FlowsMediaStream, type MediaEnd, type MediaFitness, streamEnds } from "./media.ts"
import type { FlowsDocument } from "./parse.ts"
import type { ReplayBand } from "./replay-media.ts"

/** What colours a stream's bar: a captured stream's fitness, a replayed one's band. */
export type MediaTone = MediaFitness | ReplayBand

/** One row a set's stream states, at `atUs` after its set stream's `t0Us`. */
export interface FlowsMediaSetEvent {
  readonly kind: FlowsMediaRowKind
  readonly atUs: number
  readonly label: string
  readonly sublabel: string
}

/** The rows a stream is drawn by and its tone, where its set states them. */
export interface FlowsMediaDrawn {
  readonly tone: MediaTone
  readonly events: readonly FlowsMediaSetEvent[]
}

/**
 * One stream of a set and the absolute instant, in microseconds, its
 * `firstUs`/`lastUs` (or its drawn events) count from; `stream` places it.
 */
export interface FlowsMediaSetStream {
  readonly group: number
  readonly t0Us: number
  readonly stream: FlowsMediaStream
  readonly drawn?: FlowsMediaDrawn | undefined
}

/** Streams drawn together: `key` names them on screen and in their classes. */
export interface FlowsMediaSet {
  readonly key: string
  readonly streams: readonly FlowsMediaSetStream[]
}

/** The id a stream is placed, drawn and picked by: unique across the sets. */
export const mediaStreamId = (setKey: string, group: number, stream: number): string => `${setKey}:g${group}:s${stream}`

/** The set of every call's streams the capture shows, on the capture's own clock. */
export const captureMediaSet = (document: FlowsDocument): FlowsMediaSet => ({
  key: "capture",
  streams: document.groups.flatMap((group) => {
    const t0Us = group.t0Us
    return t0Us === undefined || group.media === undefined
      ? []
      : group.media.streams.map((stream) => ({ group: group.index, t0Us, stream }))
  })
})

/** Where a stream stands: on its ends' lanes, in the unplaced column, or not on this ladder. */
export type FlowsMediaPlace =
  | {
    readonly kind: "lane"
    readonly sender: MediaEnd
    readonly receiver: MediaEnd
    readonly senderSocket: string
    readonly receiverSocket: string
  }
  | { readonly kind: "unplaced"; readonly reason: string }
  | { readonly kind: "hidden"; readonly reason: string }

export interface FlowsMediaPlacement {
  /** {@link mediaStreamId} of its set, group and stream. */
  readonly id: string
  readonly setKey: string
  readonly group: number
  readonly stream: FlowsMediaStream
  readonly place: FlowsMediaPlace
  readonly tone: MediaTone
}

export type FlowsMediaRowKind =
  | "start"
  | "payload-type"
  | "event"
  | "gap"
  | "first-heard"
  | "unplayed"
  | "stop"
  | "last-heard"

export interface FlowsMediaRow {
  readonly id: string
  readonly streamId: string
  readonly setKey: string
  readonly kind: FlowsMediaRowKind
  readonly y: number
  readonly x1: number
  readonly x2: number
  /** Milliseconds from the ladder's first drawn message, as its message rows count. */
  readonly atMs: number
  readonly label: string
  readonly sublabel: string
  readonly tone: MediaTone
  /** Its stream's figures in full, the row's tooltip, where the label holds only some. */
  readonly title?: string | undefined
}

export interface FlowsMediaBar {
  readonly streamId: string
  readonly setKey: string
  readonly x: number
  readonly y1: number
  readonly y2: number
  readonly tone: MediaTone
  /** The time a listener heard the stream, drawn hollow; else the time it was sent. */
  readonly heard?: boolean | undefined
}

/** One instant marked on a stream's bar: a telephone event it sent. */
export interface FlowsMediaMark {
  readonly streamId: string
  readonly setKey: string
  /** The middle of the bar it stands on, and the row of its instant. */
  readonly x: number
  readonly y: number
  readonly tone: MediaTone
  /** What it marks, its tooltip. */
  readonly title: string
}

export interface FlowsMediaLayout {
  readonly rows: readonly FlowsMediaRow[]
  readonly bars: readonly FlowsMediaBar[]
  /** The instants marked on the bars; absent where none is. */
  readonly marks?: readonly FlowsMediaMark[] | undefined
  /** Every stream of every set, drawn or not, in set, group and stream order. */
  readonly placements: readonly FlowsMediaPlacement[]
  /** The x of the unplaced column; undefined where no stream stands in it. */
  readonly unplacedX: number | undefined
}

export const NO_MEDIA: FlowsMediaLayout = { rows: [], bars: [], placements: [], unplacedX: undefined }

/** A stream event before the ladder gives it a height. */
export interface FlowsMediaPlanEvent {
  readonly placement: FlowsMediaPlacement
  readonly kind: FlowsMediaRowKind
  readonly ordinal: number
  readonly atUs: number
  readonly x1: number
  readonly x2: number
  readonly label: string
  readonly sublabel: string
}

export interface FlowsMediaPlan {
  readonly placements: readonly FlowsMediaPlacement[]
  /** In capture-time order. */
  readonly events: readonly FlowsMediaPlanEvent[]
  readonly unplacedX: number | undefined
}

/** An SSRC as RFC 3550 writes one: 32 bits in hex. */
export const ssrcText = (ssrc: number): string => `0x${ssrc.toString(16).padStart(8, "0")}`

/** A span in microseconds, in the unit a reader reads it by. */
export const spanText = (us: number): string =>
  Math.abs(us) >= 1_000_000 ? `${(us / 1_000_000).toFixed(2)} s` : `${(us / 1000).toFixed(1)} ms`

const FITNESS_TEXT: Readonly<Record<MediaFitness, string>> = {
  fit: "fit",
  fit_with_notes: "fit with notes",
  unfit: "unfit"
}

/** A fitness as the reader reads it. */
export const fitnessText = (fitness: MediaFitness): string => FITNESS_TEXT[fitness]

const placeOf = (
  document: FlowsDocument,
  stream: FlowsMediaStream,
  legs: ReadonlySet<number>,
  sockets: ReadonlySet<string>
): FlowsMediaPlace => {
  if (!legs.has(stream.legIndex)) return { kind: "hidden", reason: `leg ${stream.legIndex} is not drawn` }
  const ends = streamEnds(stream)
  if (ends === undefined) return { kind: "unplaced", reason: `hop ${stream.hop} of leg ${stream.legIndex} shows no initial INVITE` }
  const invite = document.legs[stream.legIndex]?.messages.find((message) =>
    message.hop === stream.hop && message.kind === "request" && message.method?.toUpperCase() === "INVITE" &&
    message.toTag === undefined
  )
  if (invite === undefined) {
    return { kind: "unplaced", reason: `hop ${stream.hop} of leg ${stream.legIndex} shows no initial INVITE` }
  }
  const socketOf = (end: MediaEnd): string => (end === "caller" ? invite.src : invite.dst)
  const senderSocket = socketOf(ends.sender)
  const receiverSocket = socketOf(ends.receiver)
  if (!sockets.has(senderSocket) || !sockets.has(receiverSocket)) {
    return { kind: "hidden", reason: `${senderSocket} → ${receiverSocket} is filtered out` }
  }
  return { kind: "lane", ...ends, senderSocket, receiverSocket }
}

const KIND_ORDER: Readonly<Record<FlowsMediaRowKind, number>> = {
  start: 0,
  unplayed: 1,
  "payload-type": 2,
  event: 3,
  gap: 4,
  "first-heard": 5,
  stop: 6,
  "last-heard": 7
}

const startSublabel = (setKey: string, stream: FlowsMediaStream): string =>
  [
    setKey === "capture" ? undefined : setKey,
    `leg ${stream.legIndex}`,
    `SSRC ${ssrcText(stream.ssrc)}`,
    stream.ssrcChange === undefined ? undefined : `after ${ssrcText(stream.ssrcChange)}`,
    `${stream.packets} pkt`,
    fitnessText(stream.screening.fitness)
  ].filter((part) => part !== undefined).join(" · ")

const eventsOf = (
  entry: FlowsMediaSetStream,
  placement: FlowsMediaPlacement,
  x1: number,
  x2: number
): Omit<FlowsMediaPlanEvent, "ordinal">[] => {
  const { stream, t0Us } = entry
  const at = (us: number) => ({ atUs: t0Us + us, x1, x2, placement })
  if (entry.drawn !== undefined) return entry.drawn.events.map((event) => ({ ...event, ...at(event.atUs) }))
  const firstPt = stream.payloadTypes[0]
  return [
    {
      ...at(stream.firstUs),
      kind: "start",
      label: `RTP start${firstPt === undefined ? "" : ` · PT ${firstPt.pt}`}`,
      sublabel: startSublabel(placement.setKey, stream)
    },
    ...stream.payloadTypes.slice(1).map((pt) => ({
      ...at(pt.firstUs),
      kind: "payload-type" as const,
      label: `PT ${pt.pt}`,
      sublabel: `${pt.packets} pkt · ${spanText(pt.lastUs - pt.firstUs)}`
    })),
    ...stream.telephoneEvents.map((event) => ({
      ...at(event.atUs),
      kind: "event" as const,
      label: "RFC 4733 event",
      sublabel: `${event.packets} pkt · RTP ts ${event.timestamp}`
    })),
    ...stream.gaps.map((gap) => ({
      ...at(gap.atUs),
      kind: "gap" as const,
      label: `gap ${gap.silentMs} ms`,
      sublabel: "silence ended"
    })),
    ...(stream.lastUs > stream.firstUs
      ? [{
        ...at(stream.lastUs),
        kind: "stop" as const,
        label: "RTP stop",
        sublabel: `${stream.packets} pkt · ${spanText(stream.lastUs - stream.firstUs)}`
      }]
      : [])
  ]
}

/** Whether a set's stream has rows: those it states, else a packet of its own. */
const hasRows = (entry: FlowsMediaSetStream): boolean =>
  entry.drawn === undefined ? entry.stream.packets > 0 : entry.drawn.events.length > 0

/**
 * Places every stream of `sets` and lists its events in capture-time order.
 * Only a stream with rows has events (a captured one with a packet, a drawn
 * one stating some); one whose leg or sockets this ladder does not draw is
 * placed `hidden` and has none.
 */
export const planMedia = (
  document: FlowsDocument,
  sets: readonly FlowsMediaSet[],
  drawn: {
    readonly legs: ReadonlySet<number>
    readonly xOf: ReadonlyMap<string, number>
    /** Where the unplaced column stands, should a stream need it. */
    readonly unplacedX: number
  }
): FlowsMediaPlan => {
  const sockets = new Set(drawn.xOf.keys())
  const placements = sets.flatMap((set) =>
    set.streams.map((entry) => ({
      entry,
      placement: {
        id: mediaStreamId(set.key, entry.group, entry.stream.index),
        setKey: set.key,
        group: entry.group,
        stream: entry.stream,
        place: placeOf(document, entry.stream, drawn.legs, sockets),
        tone: entry.drawn?.tone ?? entry.stream.screening.fitness
      } satisfies FlowsMediaPlacement
    }))
  )
  const events = placements
    .flatMap(({ entry, placement }) => {
      const place = placement.place
      if (place.kind === "hidden" || !hasRows(entry)) return []
      const x1 = place.kind === "lane" ? drawn.xOf.get(place.senderSocket) ?? drawn.unplacedX : drawn.unplacedX
      const x2 = place.kind === "lane" ? drawn.xOf.get(place.receiverSocket) ?? drawn.unplacedX : drawn.unplacedX
      return eventsOf(entry, placement, x1, x2)
    })
    .map((event, ordinal) => ({ ...event, ordinal }))
    .sort((left, right) =>
      left.atUs - right.atUs || KIND_ORDER[left.kind] - KIND_ORDER[right.kind] || left.ordinal - right.ordinal
    )
  const unplaced = placements.some(({ entry, placement }) => placement.place.kind === "unplaced" && hasRows(entry))
  return {
    placements: placements.map(({ placement }) => placement),
    events,
    unplacedX: unplaced ? drawn.unplacedX : undefined
  }
}

/**
 * The ordinal of each message and each media event among both, in capture
 * time: a message before an event of its instant. Both inputs are in time order.
 */
export const interleave = (
  messages: readonly number[],
  events: readonly number[]
): { readonly messages: readonly number[]; readonly events: readonly number[] } => {
  const messageOrdinals: number[] = []
  const eventOrdinals: number[] = []
  let next = 0
  for (const at of events) {
    while (next < messages.length && messages[next]! <= at) {
      messageOrdinals.push(next + eventOrdinals.length)
      next += 1
    }
    eventOrdinals.push(next + eventOrdinals.length)
  }
  for (; next < messages.length; next += 1) messageOrdinals.push(next + eventOrdinals.length)
  return { messages: messageOrdinals, events: eventOrdinals }
}

/** A stream's bar: its width, the space between two bars of a lane, and how far it runs past its first and last rows. */
export const MEDIA_BAR = { width: 6, spacing: 2, overhang: 6 } as const

/** Gives each event its row height and joins each stream's rows with a bar beside its sender's lane. */
export const drawMedia = (
  plan: FlowsMediaPlan,
  yOfEvent: (index: number) => number,
  t0Us: number
): FlowsMediaLayout => {
  const rows: FlowsMediaRow[] = plan.events.map((event, index) => ({
    id: `${event.placement.id}:${event.kind}:${index}`,
    streamId: event.placement.id,
    setKey: event.placement.setKey,
    kind: event.kind,
    y: yOfEvent(index),
    x1: event.x1,
    x2: event.x2,
    atMs: (event.atUs - t0Us) / 1000,
    label: event.label,
    sublabel: event.sublabel,
    tone: event.placement.tone
  }))
  const spans = new Map<string, { x: number; y1: number; y2: number; row: FlowsMediaRow }>()
  for (const row of rows) {
    const span = spans.get(row.streamId)
    if (span === undefined) spans.set(row.streamId, { x: row.x1, y1: row.y, y2: row.y, row })
    else span.y2 = row.y
  }
  const perLane = new Map<number, number>()
  const bars: FlowsMediaBar[] = [...spans.values()].map((span) => {
    const before = perLane.get(span.x) ?? 0
    perLane.set(span.x, before + 1)
    return {
      streamId: span.row.streamId,
      setKey: span.row.setKey,
      x: span.x + 4 + before * (MEDIA_BAR.width + MEDIA_BAR.spacing),
      y1: span.y1 - MEDIA_BAR.overhang,
      y2: span.y2 + MEDIA_BAR.overhang,
      tone: span.row.tone
    }
  })
  return { rows, bars, placements: plan.placements, unplacedX: plan.unplacedX }
}
