/**
 * A replayed cell's media as its bundle's `media.json` states it
 * (`pivot-replay` `media::report::MediaReport`): per
 * stream an endpoint played, what it sent, what its listener heard, what was
 * missed at its start and lost after it, each banded; per leg, what its
 * endpoint sent and heard and the streams it did not play; the media rules'
 * findings; what the system forwarded per hop. Read tolerantly: a stream
 * lacking a field it is shown by is left out with a warning, never guessed; a
 * figure shown beside those (the longest run lost, the payload types, the
 * telephone events sent and heard) is absent where the report states none or
 * one that does not read.
 */

/** Where a figure in milliseconds stands against the listener quality's thresholds. */
export type ReplayBand = "normal" | "degraded" | "failing"

/** The thresholds a report's bands are cut at: normal up to the first, failing past the second. */
export interface ReplayThresholds {
  readonly normalUpToMs: number
  readonly failingPastMs: number
}

/** One stream an endpoint played, as it came out. */
export interface ReplayStream {
  /** Its index in the replayed document's `media.streams`. */
  readonly stream: number
  readonly fromLeg: string
  /** The leg whose endpoint heard it; undefined where none did. */
  readonly toLeg: string | undefined
  /** Whether a leg of its call has an endpoint to hear it. */
  readonly listened: boolean
  readonly ptimeMs: number
  /** Opaque frames of a codec's size and timing: its figures hold, its audio is not judged. */
  readonly opaque: boolean
  /** False where it waited for an address until its leg's media ended. */
  readonly played: boolean
  readonly sent: number
  /** Those sent up to its listener's dialog end. */
  readonly counted: number
  readonly heard: number
  /** Due while its leg's direction was closed: owed to no one. */
  readonly withheld: number
  /** Past its due instant, waiting for an address; for one never played, what it owed. */
  readonly waitedMs: number
  /** The counted packets sent before the first heard. */
  readonly cutMs: number
  /** The band of the wait and the cut together. */
  readonly cut: ReplayBand
  /** It owed its listener something and its listener heard none of it. */
  readonly unheard: boolean
  readonly lostMs: number
  readonly lost: ReplayBand
  /**
   * Its first packet sent, the earliest arrival at its listener of a counted
   * packet, and its last sent, in ms after its due instant (its start step
   * met, plus its offset); undefined where the report states none.
   */
  readonly firstSentMs: number | undefined
  readonly firstHeardMs: number | undefined
  readonly lastSentMs: number | undefined
  /** The latest arrival at its listener of a counted packet, in ms after its due instant; undefined where the report states none. */
  readonly lastHeardMs: number | undefined
  /** Each stretch between the two in which its listener noticed that it heard none of it, in ms after its due instant; absent where the report states none. */
  readonly silencesMs?: ReadonlyArray<readonly [from: number, to: number]> | undefined
  /** The file keeping what its listener heard; absent where the report names none. */
  readonly audio?: ReplayAudio | undefined
  /** The longest run of counted packets lost after the first heard, in ms; absent where the report states none. */
  readonly longestLostMs?: number | undefined
  /** The payload types it sent, in the order first sent; absent where the report states none. */
  readonly payloadTypes?: readonly number[] | undefined
  /** The telephone events it sent, in the order they began; absent where the report states none. */
  readonly events?: readonly ReplayEvent[] | undefined
  /** Why its audio was not judged, its figures then holding nothing; absent where it was. */
  readonly unverified?: string | undefined
}

/**
 * One telephone event a stream sent (`pivot-replay` `media::events::SentEvent`):
 * its first packet in ms after the stream's due instant, its packets sent and
 * heard, and the digit its script played, where the report states it.
 */
export interface ReplayEvent {
  readonly afterDueMs: number
  readonly packets: number
  readonly heardPackets: number
  readonly digit: number | undefined
}

/**
 * One telephone event a leg's endpoint heard: the digit of the event its
 * source sent that answers it, one heard for one sent, whether its end
 * arrived, and whether no event sent answers it (no digit stated then).
 */
export interface ReplayHeardEvent {
  readonly digit: number | undefined
  readonly ended: boolean
  readonly unexpected: boolean
}

/** The DTMF symbols of RFC 4733 §3.2's event codes 0 to 15. */
const DTMF = "0123456789*#ABCD"

/** An event by its digit: its DTMF symbol, its code past them, or neither where the report states none. */
export const eventName = (event: { readonly digit: number | undefined }): string =>
  event.digit === undefined
    ? "RFC 4733 event"
    : event.digit < DTMF.length
    ? `DTMF ${DTMF[event.digit]}`
    : `event ${event.digit}`

/** A sent event, its instant and its counts. */
export const eventText = (event: ReplayEvent): string =>
  `${eventName(event)} at ${event.afterDueMs} ms: ${event.packets} sent, ${event.heardPackets} heard`

/**
 * A stream's kept file (`pivot-replay` `media::keep::StreamAudio`): its path
 * in the bundle, the instant of its first sample in ms after the stream's
 * due instant, and its samples at `rate` a second.
 */
export interface ReplayAudio {
  readonly file: string
  readonly startsAfterDueMs: number
  readonly samples: number
  readonly rate: number
}

/** A stream of a leg's actor its endpoint did not play, and why. */
export interface ReplayUnplayed {
  readonly stream: number
  readonly why: string
}

/** What one leg's endpoint sent and heard. */
export interface ReplayLeg {
  readonly leg: string
  readonly local: string
  readonly sent: number
  readonly heard: number
  readonly heardStreams: number
  /** The sources it heard that no endpoint sent: the system's own. */
  readonly heardForeign: number
  readonly rtcpSent: number
  readonly rtcpHeard: number
  readonly stated: readonly string[]
  /** What the capture shows the system sending on the leg. */
  readonly referenceStreams: number
  readonly referencePackets: number
  readonly unplayed: readonly ReplayUnplayed[]
  /** The streams whose leg's media ended before they were due. */
  readonly endedBefore: readonly number[]
  /** The telephone events its endpoint heard; absent where the report states none. */
  readonly heardEvents?: readonly ReplayHeardEvent[] | undefined
}

/** A stream an endpoint was to play with no outcome, or several. */
export interface ReplayUnaccounted {
  readonly leg: string
  readonly stream: number
  readonly outcomes: number
}

/** One kind of media rule finding, and the party it charges. */
export interface ReplayFinding {
  readonly rule: string
  readonly kind: string
  readonly gates: boolean
  readonly charged: string
  readonly count: number
}

/** What the system did with the packets one source sent to one of its ports. */
export interface ReplayHop {
  readonly from: string
  readonly to: string
  readonly sent: number
  readonly forwarded: number
  readonly notForwarded: number
  readonly refused: number
}

/**
 * The model a report's media is judged by: each packet heard by its RTP
 * numbering, or the audio each listener played out through a buffer of
 * `playoutDepthMs`. A report stating none is judged by packets.
 */
export type ReplayJudgedBy =
  | { readonly by: "packets" }
  | { readonly by: "audio"; readonly playoutDepthMs: number | undefined }

export interface ReplayMedia {
  readonly mode: string
  readonly judgedBy: ReplayJudgedBy
  readonly audio: string
  readonly thresholds: ReplayThresholds | undefined
  readonly streams: readonly ReplayStream[]
  readonly legs: readonly ReplayLeg[]
  readonly unaccounted: readonly ReplayUnaccounted[]
  readonly findings: readonly ReplayFinding[]
  readonly hops: readonly ReplayHop[]
}

const record = (value: unknown): Record<string, unknown> | undefined =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined

const int = (value: unknown): number | undefined => (typeof value === "number" && Number.isFinite(value) ? value : undefined)

const str = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined)

const bool = (value: unknown): boolean | undefined => (typeof value === "boolean" ? value : undefined)

const list = (value: unknown): readonly unknown[] => (Array.isArray(value) ? value : [])

const bandOf = (value: unknown): ReplayBand | undefined =>
  value === "normal" || value === "degraded" || value === "failing" ? value : undefined

/** What a stream is shown by, and the first field this entry lacks. */
const missingField = (entry: Record<string, unknown>): string | undefined => {
  const required: readonly [string, (value: unknown) => unknown][] = [
    ["stream", int],
    ["from_leg", str],
    ["played", bool],
    ["sent", int],
    ["counted", int],
    ["heard", int],
    ["waited_ms", int],
    ["cut_ms", int],
    ["cut", bandOf],
    ["lost_ms", int],
    ["lost", bandOf]
  ]
  return required.find(([field, read]) => read(entry[field]) === undefined)?.[0]
}

/** A stream's `audio`, where it states a file, a start, and a positive count of samples and rate. */
const audioOf = (value: unknown): ReplayAudio | undefined => {
  const entry = record(value)
  const file = str(entry?.["file"])
  const startsAfterDueMs = int(entry?.["starts_after_due_ms"])
  const samples = int(entry?.["samples"])
  const rate = int(entry?.["rate"])
  if (file === undefined || startsAfterDueMs === undefined || samples === undefined || rate === undefined) return undefined
  return samples > 0 && rate > 0 ? { file, startsAfterDueMs, samples, rate } : undefined
}

/** A count: a whole number, zero or more. */
const whole = (value: unknown): number | undefined =>
  typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : undefined

/** A stream's silence, where it states both its ends. */
const silenceOf = (value: unknown): (readonly [number, number])[] => {
  const [from, to] = list(value).map(whole)
  return from === undefined || to === undefined ? [] : [[from, to]]
}

/** A stream's sent event, where it states its instant and both counts. */
const eventOf = (value: unknown): ReplayEvent[] => {
  const entry = record(value)
  const afterDueMs = whole(entry?.["after_due_ms"])
  const packets = whole(entry?.["packets"])
  const heardPackets = whole(entry?.["heard_packets"])
  if (afterDueMs === undefined || packets === undefined || heardPackets === undefined) return []
  return [{ afterDueMs, packets, heardPackets, digit: whole(entry?.["digit"]) }]
}

/** A leg's heard event, where it states whether its end arrived. */
const heardEventOf = (value: unknown): ReplayHeardEvent[] => {
  const entry = record(value)
  const ended = bool(entry?.["ended"])
  return ended === undefined ? [] : [{ digit: whole(entry?.["digit"]), ended, unexpected: entry?.["unexpected"] === true }]
}

/** What `list` holds that `read` reads, absent where that is nothing. */
const someOf = <T>(value: unknown, read: (entry: unknown) => T[]): readonly T[] | undefined => {
  const found = list(value).flatMap(read)
  return found.length === 0 ? undefined : found
}

/** The figures a report states beside those a stream is shown by, each absent where it states none. */
const extrasOf = (entry: Record<string, unknown>): Pick<ReplayStream, "longestLostMs" | "silencesMs" | "payloadTypes" | "events" | "unverified"> => {
  const longestLostMs = whole(entry["longest_lost_ms"])
  const silencesMs = someOf(entry["silences"], silenceOf)
  const payloadTypes = someOf(entry["payload_types"], (pt) => (whole(pt) === undefined ? [] : [pt as number]))
  const events = someOf(entry["events"], eventOf)
  const unverified = str(entry["unverified"])
  return {
    ...(longestLostMs === undefined || longestLostMs === 0 ? {} : { longestLostMs }),
    ...(silencesMs === undefined ? {} : { silencesMs }),
    ...(payloadTypes === undefined ? {} : { payloadTypes }),
    ...(events === undefined ? {} : { events }),
    ...(unverified === undefined ? {} : { unverified })
  }
}

const stream = (value: unknown, index: number, warnings: string[]): ReplayStream[] => {
  const entry = record(value)
  if (entry === undefined) {
    warnings.push(`media.json stream ${index}: not an object`)
    return []
  }
  const missing = missingField(entry)
  if (missing !== undefined) {
    warnings.push(`media.json stream ${index}: no ${missing}`)
    return []
  }
  const audio = audioOf(entry["audio"])
  return [{
    stream: entry["stream"] as number,
    fromLeg: entry["from_leg"] as string,
    toLeg: str(entry["to_leg"]),
    listened: bool(entry["listened"]) ?? true,
    ptimeMs: int(entry["ptime_ms"]) ?? 20,
    opaque: entry["opaque"] === true,
    played: entry["played"] as boolean,
    sent: entry["sent"] as number,
    counted: entry["counted"] as number,
    heard: entry["heard"] as number,
    withheld: int(entry["withheld"]) ?? 0,
    waitedMs: entry["waited_ms"] as number,
    cutMs: entry["cut_ms"] as number,
    cut: entry["cut"] as ReplayBand,
    unheard: entry["unheard"] === true,
    lostMs: entry["lost_ms"] as number,
    lost: entry["lost"] as ReplayBand,
    firstSentMs: int(entry["first_sent_ms"]),
    firstHeardMs: int(entry["first_heard_ms"]),
    lastSentMs: int(entry["last_sent_ms"]),
    lastHeardMs: int(entry["last_heard_ms"]),
    ...(audio === undefined ? {} : { audio }),
    ...extrasOf(entry)
  }]
}

const indices = (value: unknown): readonly number[] => list(value).flatMap((at) => (int(at) === undefined ? [] : [at as number]))

const unplayed = (value: unknown): readonly ReplayUnplayed[] =>
  list(value).flatMap((pair) => {
    const [at, why] = Array.isArray(pair) ? pair : []
    return int(at) === undefined || str(why) === undefined ? [] : [{ stream: at as number, why: why as string }]
  })

const leg = (value: unknown, index: number, warnings: string[]): ReplayLeg[] => {
  const entry = record(value)
  const name = str(entry?.["leg"])
  if (entry === undefined || name === undefined) {
    warnings.push(`media.json leg ${index}: no leg`)
    return []
  }
  const heardEvents = someOf(entry["heard_events"], heardEventOf)
  return [{
    leg: name,
    local: str(entry["local"]) ?? "",
    sent: int(entry["sent"]) ?? 0,
    heard: int(entry["heard"]) ?? 0,
    heardStreams: int(entry["heard_streams"]) ?? 0,
    heardForeign: int(entry["heard_foreign"]) ?? 0,
    rtcpSent: int(entry["rtcp_sent"]) ?? 0,
    rtcpHeard: int(entry["rtcp_heard"]) ?? 0,
    stated: list(entry["stated"]).flatMap((at) => (str(at) === undefined ? [] : [at as string])),
    referenceStreams: int(entry["reference_streams"]) ?? 0,
    referencePackets: int(entry["reference_packets"]) ?? 0,
    unplayed: unplayed(entry["unplayed"]),
    endedBefore: indices(entry["ended_before"]),
    ...(heardEvents === undefined ? {} : { heardEvents })
  }]
}

const unaccounted = (value: unknown): ReplayUnaccounted[] => {
  const entry = record(value)
  const name = str(entry?.["leg"])
  const at = int(entry?.["stream"])
  return name === undefined || at === undefined ? [] : [{ leg: name, stream: at, outcomes: int(entry?.["outcomes"]) ?? 0 }]
}

const finding = (value: unknown): ReplayFinding[] => {
  const entry = record(value)
  const rule = str(entry?.["rule"])
  const kind = str(entry?.["kind"])
  if (rule === undefined || kind === undefined) return []
  return [{
    rule,
    kind,
    gates: entry?.["gates"] === true,
    charged: str(entry?.["charged"]) ?? "",
    count: int(entry?.["count"]) ?? 0
  }]
}

const hop = (value: unknown): ReplayHop[] => {
  const entry = record(value)
  const from = str(entry?.["from"])
  const to = str(entry?.["to"])
  if (from === undefined || to === undefined) return []
  return [{
    from,
    to,
    sent: int(entry?.["sent"]) ?? 0,
    forwarded: int(entry?.["forwarded"]) ?? 0,
    notForwarded: int(entry?.["not_forwarded"]) ?? 0,
    refused: int(entry?.["refused"]) ?? 0
  }]
}

const thresholds = (value: unknown): ReplayThresholds | undefined => {
  const entry = record(value)
  const normalUpToMs = int(entry?.["normal_up_to_ms"])
  const failingPastMs = int(entry?.["failing_past_ms"])
  return normalUpToMs === undefined || failingPastMs === undefined ? undefined : { normalUpToMs, failingPastMs }
}

/**
 * A bundle's `media.json`: undefined, with a warning, where it is not a
 * report (not an object, or no `figures`); else every stream and leg it can
 * show.
 */
export const readReplayMedia = (value: unknown, warnings: string[]): ReplayMedia | undefined => {
  const media = record(value)
  const figures = record(media?.["figures"])
  if (media === undefined || figures === undefined) {
    warnings.push(media === undefined ? "media.json: not an object" : "media.json: no figures")
    return undefined
  }
  return {
    mode: str(media["mode"]) ?? "",
    judgedBy: media["judged_by"] === "audio" ? { by: "audio", playoutDepthMs: int(media["playout_depth_ms"]) } : { by: "packets" },
    audio: str(media["audio"]) ?? "",
    thresholds: thresholds(media["thresholds"]),
    streams: list(figures["streams"]).flatMap((entry, index) => stream(entry, index, warnings)),
    legs: list(figures["legs"]).flatMap((entry, index) => leg(entry, index, warnings)),
    unaccounted: list(figures["unaccounted"]).flatMap(unaccounted),
    findings: list(media["findings"]).flatMap(finding),
    hops: list(media["hops"]).flatMap(hop)
  }
}

/** What a stream's listener missed at its start: the wait and the cut together. */
export const startMs = (stream: Pick<ReplayStream, "waitedMs" | "cutMs">): number => stream.waitedMs + stream.cutMs

const BAND_ORDER: Readonly<Record<ReplayBand, number>> = { normal: 0, degraded: 1, failing: 2 }

/** The worse of two bands. */
export const worseBand = (left: ReplayBand, right: ReplayBand): ReplayBand =>
  BAND_ORDER[left] >= BAND_ORDER[right] ? left : right

/** A stream's standing in one band: the worse of its two (an unheard stream's cut is degraded at least). */
export const replayTone = (stream: Pick<ReplayStream, "cut" | "lost">): ReplayBand => worseBand(stream.cut, stream.lost)
