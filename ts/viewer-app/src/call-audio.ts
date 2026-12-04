/**
 * What a call's player plays: each stream whose bundle keeps a file of what
 * its listener heard, where its control stands on the ladder (its start row),
 * where its file stands on the run's clock, and the side it is heard on:
 * what the caller hears on the left, what the callee hears on the right, any
 * other party in the centre. Only a report of the shape mode and the
 * synthetic audio has a player: the site serves no other's files.
 */
import {
  besideX,
  type LadderLayout,
  type RecordedMessage,
  runStreamId,
  streamAudioPlaces,
  yAtUs
} from "@sip/viewer-core"
import { readPivot } from "./document.ts"
import type { ReadReplay } from "./replay-media.ts"

/** Where a listener hears: the caller left, the callee right, any other party in the centre. */
export type Side = "left" | "right" | "centre"

/** The stereo pan of each side. */
export const PAN: Readonly<Record<Side, number>> = { left: -1, right: 1, centre: 0 }

/** One stream a call's player plays. */
export interface CallStream {
  readonly stream: number
  /** Where the site serves its file. */
  readonly href: string
  /** Its first sample and just past its last, in microseconds on the run's clock. */
  readonly fromUs: number
  readonly toUs: number
  /** The leg that heard it, and the side it is heard on. */
  readonly toLeg: string | undefined
  readonly side: Side
  /** Where its control stands on the ladder: right of its start row. */
  readonly x: number
  readonly y: number
}

/** A call's player: its streams in stream order, and the span they cover together. */
export interface CallAudioPlan {
  readonly streams: readonly CallStream[]
  readonly fromUs: number
  readonly toUs: number
}

/** A leg of the call's document: its actor and the side of the dialog its actor is on. */
export interface CallLeg {
  readonly id: string
  readonly actor: string
  readonly dir: "out" | "in"
}

/** The legs of a bundle's `pivot.json`; none where it is not a document the viewer reads. */
export const legsOf = (pivot: unknown): readonly CallLeg[] => {
  const read = readPivot(pivot)
  return read.ok ? read.document.legs : []
}

/**
 * The side each leg's listener hears on: the actor of the first leg it
 * dials out on is the caller, of the first it is dialled in on the callee;
 * with no document, the first of `recorded` (the recording's legs, which it
 * lists by name and the ladder draws as the caller's and the callee's in that
 * order) is the caller's and the second the callee's.
 */
export const sidesOf = (legs: readonly CallLeg[], recorded: readonly string[]): (leg: string | undefined) => Side => {
  if (legs.length === 0) {
    return (leg) => (leg === undefined ? "centre" : leg === recorded[0] ? "left" : leg === recorded[1] ? "right" : "centre")
  }
  const actorOf = new Map(legs.map((leg) => [leg.id, leg.actor]))
  const caller = legs.find((leg) => leg.dir === "out")?.actor
  const callee = legs.find((leg) => leg.dir === "in")?.actor
  return (leg) => {
    const actor = leg === undefined ? undefined : actorOf.get(leg)
    return actor === undefined ? "centre" : actor === caller ? "left" : actor === callee ? "right" : "centre"
  }
}

/**
 * The player of a ladder `layout` drawn from `messages` and the bundle's
 * media `read`, each file served at `hrefOf(stream)`; undefined where the
 * report is not of the shape mode and the synthetic audio, or names no file
 * a stream's place can be read for.
 */
export const callAudioPlan = (
  layout: LadderLayout,
  messages: readonly RecordedMessage[],
  read: ReadReplay | undefined,
  side: (leg: string | undefined) => Side,
  hrefOf: (stream: number) => string
): CallAudioPlan | undefined => {
  const media = read?.media
  if (read === undefined || media === undefined || media.mode !== "shape" || media.audio !== "synthetic") return undefined
  const rows = new Map((layout.media?.rows ?? []).map((row) => [row.id, row]))
  const streams = streamAudioPlaces(messages, read.streams).flatMap((place): CallStream[] => {
    const start = rows.get(`${runStreamId(place.stream)}:start`)
    const y = start?.y ?? yAtUs(layout, place.fromUs)
    if (y === undefined) return []
    return [{
      stream: place.stream,
      href: hrefOf(place.stream),
      fromUs: place.fromUs,
      toUs: place.toUs,
      toLeg: place.toLeg,
      side: side(place.toLeg),
      x: besideX(layout, start === undefined ? layout.width - layout.options.badgeGutter : Math.max(start.x1, start.x2)),
      y
    }]
  })
  if (streams.length === 0) return undefined
  return {
    streams,
    fromUs: Math.min(...streams.map((one) => one.fromUs)),
    toUs: Math.max(...streams.map((one) => one.toUs))
  }
}

/** When and from where one stream's file starts, to play from `atUs`: `delaySec` from now, `offsetSec` into the file. */
export interface Scheduled {
  readonly stream: number
  readonly delaySec: number
  readonly offsetSec: number
}

/** Each of `streams` still to be heard from `atUs` on the run's clock, scheduled at its place; one already over is left out. */
export const schedule = (streams: readonly Pick<CallStream, "stream" | "fromUs" | "toUs">[], atUs: number): readonly Scheduled[] =>
  streams.flatMap((one) =>
    atUs >= one.toUs
      ? []
      : [{
        stream: one.stream,
        delaySec: Math.max(one.fromUs - atUs, 0) / 1_000_000,
        offsetSec: Math.max(atUs - one.fromUs, 0) / 1_000_000
      }]
  )

/** Where the site serves stream `stream`'s file of a campaign cell. */
export const cellAudioHref = (capture: string, session: string, cell: string, stream: number): string =>
  `/api/triage/${encodeURIComponent(capture)}/cells/${encodeURIComponent(session)}/${encodeURIComponent(cell)}/audio/${stream}`

/** Where the site serves stream `stream`'s file of a run. */
export const runAudioHref = (id: string, stream: number): string => `/api/runs/${encodeURIComponent(id)}/audio/${stream}`
