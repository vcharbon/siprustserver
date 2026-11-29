/**
 * A call's media as a flows document states it: a group's `media`, read
 * tolerantly into the fields a viewer draws (`@sip/contracts` `flows-media.ts`
 * holds the contract, ADR-0074 §7 the decision). Instants stay microseconds
 * after the group's `t0_us`.
 *
 * Nothing of a payload is in the section, so nothing of one is read: an RFC
 * 4733 event is its instant and its packets, never a digit.
 */

/** The end of the dialog at a hop that stated a stream's description. */
export type MediaEnd = "caller" | "callee"

/** Whether a stream is fit to replay, by the media rules' screening. */
export type MediaFitness = "fit" | "fit_with_notes" | "unfit"

/** How much of a call's negotiation the capture shows. */
export type MediaSignalled = "none" | "read" | "start_unseen"

export interface FlowsMediaPayloadType {
  readonly pt: number
  readonly packets: number
  readonly firstUs: number
  readonly lastUs: number
}

/** Nearest-rank figures over a stream's packet intervals, in microseconds. */
export interface FlowsMediaIntervals {
  readonly p10: number
  readonly p50: number
  readonly p90: number
  readonly p99: number
  readonly max: number
}

/** One RFC 4733 event: its RTP timestamp, its first packet and its packets. */
export interface FlowsMediaEvent {
  readonly timestamp: number
  readonly atUs: number
  readonly packets: number
}

/** A silence of the sender, ended by the packet at `atUs`. */
export interface FlowsMediaGap {
  readonly atUs: number
  readonly silentMs: number
}

export interface FlowsMediaRtcp {
  readonly packets: number
  readonly types: readonly number[]
  readonly intervalUsP50: number | undefined
}

/** One kind of finding (`<rule token>/<kind>`) and its occurrences. */
export interface FlowsMediaFinding {
  readonly kind: string
  readonly count: number
}

export interface FlowsStreamScreening {
  readonly fitness: MediaFitness
  /** False where no pair of an element's ports names the stream (`no_pair`). */
  readonly passThroughApplied: boolean
  readonly startUnseen: boolean
  readonly findings: readonly FlowsMediaFinding[]
}

/** One RTP stream: a source, a destination and an SSRC, attached to the description that stated it. */
export interface FlowsMediaStream {
  /** Its index in the group's `media.streams`. */
  readonly index: number
  readonly legIndex: number
  /** The hop of that leg the description was seen at: an index into its `hops`. */
  readonly hop: number
  readonly author: MediaEnd | undefined
  readonly announcedBy: "source" | "destination" | "both"
  readonly src: string
  readonly dst: string
  readonly ssrc: number
  readonly packets: number
  readonly firstUs: number
  readonly lastUs: number
  /** Its first packet against its leg's first 2xx to the initial INVITE: negative for early media. */
  readonly afterAnswerUs: number | undefined
  readonly payloadTypes: readonly FlowsMediaPayloadType[]
  readonly intervals: FlowsMediaIntervals | undefined
  readonly timestampStep: number | undefined
  readonly lost: number
  readonly reordered: number
  readonly captureDups: number
  readonly markersUs: readonly number[]
  readonly telephoneEvents: readonly FlowsMediaEvent[]
  readonly gaps: readonly FlowsMediaGap[]
  /** The SSRC of the stream it took over its source and destination from. */
  readonly ssrcChange: number | undefined
  readonly rtcp: FlowsMediaRtcp | undefined
  readonly screening: FlowsStreamScreening
}

/** The media of one call: its streams and the media rules' verdict on it. */
export interface FlowsCallMedia {
  readonly streams: readonly FlowsMediaStream[]
  readonly signalled: MediaSignalled
  readonly fit: number
  readonly fitWithNotes: number
  readonly unfit: number
  /** Every kind over the call, on a stream or not. */
  readonly findings: readonly FlowsMediaFinding[]
  /** The kinds counted on no stream. */
  readonly elsewhere: readonly FlowsMediaFinding[]
  readonly rtcpWithoutStream: number
  readonly unreadable: number
}

const record = (value: unknown): Record<string, unknown> | undefined =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined

const int = (value: unknown): number | undefined => (typeof value === "number" && Number.isFinite(value) ? value : undefined)

const str = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined)

const list = (value: unknown): readonly unknown[] => (Array.isArray(value) ? value : [])

const findings = (value: unknown): readonly FlowsMediaFinding[] =>
  Object.entries(record(value) ?? {})
    .flatMap(([kind, count]) => {
      const counted = int(count)
      return counted === undefined ? [] : [{ kind, count: counted }]
    })
    .sort((left, right) => left.kind.localeCompare(right.kind))

const fitnessOf = (value: unknown): MediaFitness | undefined =>
  value === "fit" || value === "fit_with_notes" || value === "unfit" ? value : undefined

const endOf = (value: unknown): MediaEnd | undefined => (value === "caller" || value === "callee" ? value : undefined)

const announcedOf = (value: unknown): FlowsMediaStream["announcedBy"] | undefined =>
  value === "source" || value === "destination" || value === "both" ? value : undefined

const payloadType = (value: unknown): FlowsMediaPayloadType[] => {
  const entry = record(value)
  const pt = int(entry?.["pt"])
  const firstUs = int(entry?.["first_us"])
  if (entry === undefined || pt === undefined || firstUs === undefined) return []
  return [{ pt, packets: int(entry["packets"]) ?? 0, firstUs, lastUs: int(entry["last_us"]) ?? firstUs }]
}

const intervals = (value: unknown): FlowsMediaIntervals | undefined => {
  const entry = record(value)
  const p50 = int(entry?.["p50"])
  if (entry === undefined || p50 === undefined) return undefined
  return {
    p10: int(entry["p10"]) ?? p50,
    p50,
    p90: int(entry["p90"]) ?? p50,
    p99: int(entry["p99"]) ?? p50,
    max: int(entry["max"]) ?? p50
  }
}

const event = (value: unknown): FlowsMediaEvent[] => {
  const entry = record(value)
  const atUs = int(entry?.["at_us"])
  if (entry === undefined || atUs === undefined) return []
  return [{ timestamp: int(entry["timestamp"]) ?? 0, atUs, packets: int(entry["packets"]) ?? 0 }]
}

const gap = (value: unknown): FlowsMediaGap[] => {
  const entry = record(value)
  const atUs = int(entry?.["at_us"])
  const silentMs = int(entry?.["silent_ms"])
  return atUs === undefined || silentMs === undefined ? [] : [{ atUs, silentMs }]
}

const rtcp = (value: unknown): FlowsMediaRtcp | undefined => {
  const entry = record(value)
  if (entry === undefined) return undefined
  return {
    packets: int(entry["packets"]) ?? 0,
    types: list(entry["types"]).flatMap((type) => (int(type) === undefined ? [] : [type as number])),
    intervalUsP50: int(entry["interval_us_p50"])
  }
}

/** The fields a stream cannot be drawn without, and the first one this entry lacks. */
const missingField = (entry: Record<string, unknown>): string | undefined => {
  const required: readonly [string, (value: unknown) => unknown][] = [
    ["leg", int],
    ["hop", int],
    ["src", str],
    ["dst", str],
    ["ssrc", int],
    ["packets", int],
    ["first_us", int],
    ["last_us", int],
    ["announced_by", announcedOf]
  ]
  return required.find(([field, read]) => read(entry[field]) === undefined)?.[0]
    ?? (fitnessOf(record(entry["screening"])?.["fitness"]) === undefined ? "screening.fitness" : undefined)
}

const stream = (value: unknown, index: number, where: string, warnings: string[]): FlowsMediaStream[] => {
  const entry = record(value)
  if (entry === undefined) {
    warnings.push(`${where} stream ${index}: not an object`)
    return []
  }
  const missing = missingField(entry)
  if (missing !== undefined) {
    warnings.push(`${where} stream ${index}: no ${missing}`)
    return []
  }
  const screening = record(entry["screening"]) ?? {}
  const sequence = record(entry["sequence"])
  return [{
    index,
    legIndex: entry["leg"] as number,
    hop: entry["hop"] as number,
    author: endOf(entry["author"]),
    announcedBy: announcedOf(entry["announced_by"]) ?? "both",
    src: entry["src"] as string,
    dst: entry["dst"] as string,
    ssrc: entry["ssrc"] as number,
    packets: entry["packets"] as number,
    firstUs: entry["first_us"] as number,
    lastUs: entry["last_us"] as number,
    afterAnswerUs: int(entry["after_answer_us"]),
    payloadTypes: list(entry["payload_types"]).flatMap(payloadType),
    intervals: intervals(entry["interval_us"]),
    timestampStep: int(entry["timestamp_step"]),
    lost: int(sequence?.["lost"]) ?? 0,
    reordered: int(sequence?.["reordered"]) ?? 0,
    captureDups: int(entry["capture_dups"]) ?? 0,
    markersUs: list(entry["markers_us"]).flatMap((at) => (int(at) === undefined ? [] : [at as number])),
    telephoneEvents: list(entry["telephone_events"]).flatMap(event),
    gaps: list(entry["gaps"]).flatMap(gap),
    ssrcChange: int(entry["ssrc_change"]),
    rtcp: rtcp(entry["rtcp"]),
    screening: {
      fitness: screening["fitness"] as MediaFitness,
      passThroughApplied: screening["pass_through"] !== "no_pair",
      startUnseen: screening["start_unseen"] === true,
      findings: findings(screening["kinds"])
    }
  }]
}

const signalledOf = (value: unknown): MediaSignalled =>
  value === "read" || value === "start_unseen" ? value : "none"

/**
 * A group's `media`: undefined where the group has none, the streams it can
 * draw where it has one. A stream lacking a field it is drawn by is left out
 * with a warning, never guessed.
 */
export const readCallMedia = (value: unknown, where: string, warnings: string[]): FlowsCallMedia | undefined => {
  if (value === undefined || value === null) return undefined
  const media = record(value)
  if (media === undefined) {
    warnings.push(`${where} media: not an object`)
    return undefined
  }
  const screening = record(media["screening"]) ?? {}
  return {
    streams: list(media["streams"]).flatMap((entry, index) => stream(entry, index, where, warnings)),
    signalled: signalledOf(screening["signalled"]),
    fit: int(screening["fit"]) ?? 0,
    fitWithNotes: int(screening["fit_with_notes"]) ?? 0,
    unfit: int(screening["unfit"]) ?? 0,
    findings: findings(screening["kinds"]),
    elsewhere: findings(screening["elsewhere"]),
    rtcpWithoutStream: int(media["rtcp_without_stream"]) ?? 0,
    unreadable: int(media["unreadable"]) ?? 0
  }
}

/** Which end of the dialog a stream flows from and to: toward its description's author unless that description states its source alone (ADR-0074 §4). */
export const streamEnds = (
  stream: Pick<FlowsMediaStream, "author" | "announcedBy">
): { readonly sender: MediaEnd; readonly receiver: MediaEnd } | undefined => {
  if (stream.author === undefined) return undefined
  const other: MediaEnd = stream.author === "caller" ? "callee" : "caller"
  return stream.announcedBy === "source"
    ? { sender: stream.author, receiver: other }
    : { sender: other, receiver: stream.author }
}

/** The worst fitness of a call's streams; undefined for a call with none. */
export const worstFitness = (fitness: readonly MediaFitness[]): MediaFitness | undefined =>
  fitness.includes("unfit")
    ? "unfit"
    : fitness.includes("fit_with_notes")
    ? "fit_with_notes"
    : fitness.includes("fit")
    ? "fit"
    : undefined
