/**
 * The pivot's `media` (`PCAP2TEST_PIVOT_V3.md` §12), mirroring
 * `pivot_schema::media`: the shape of each RTP stream the capture showed on a
 * leg of the document, what a replay in shape mode plays toward the system
 * under test or expects from it. Read by a lane that replays media.
 *
 * A stream names no address and no payload. Its leg and its sender place it,
 * its `start` times it against the signalling, and every instant inside it is
 * in microseconds after its own first packet.
 */
import * as Schema from "effect/Schema"
import { Side } from "./placement.js"

/** Where a stream sits in the flows document: the per-flow payload cache's key. */
export const ObservedStream = Schema.Struct({
  group: Schema.Int,
  stream: Schema.Int
})
export interface ObservedStream extends Schema.Schema.Type<typeof ObservedStream> {}

/** A stream's first packet after the latest step of its leg observed at or before it, else the leg's first step. */
export const StreamStart = Schema.Struct({
  step: Schema.String,
  after_us: Schema.Int
})
export interface StreamStart extends Schema.Schema.Type<typeof StreamStart> {}

/** One payload type of a stream: its first and last packet, not its runs. */
export const StreamPayload = Schema.Struct({
  pt: Schema.Int,
  packets: Schema.Int,
  from_us: Schema.Int,
  until_us: Schema.Int
})
export interface StreamPayload extends Schema.Schema.Type<typeof StreamPayload> {}

/** A span a stream's sender sent without a silence past the flows document's gap. */
export const Talkspurt = Schema.Struct({
  from_us: Schema.Int,
  until_us: Schema.Int
})
export interface Talkspurt extends Schema.Schema.Type<typeof Talkspurt> {}

/** One RFC 4733 event as a record shows it: its first packet and how many it took. */
export const StreamEvent = Schema.Struct({
  at_us: Schema.Int,
  packets: Schema.Int,
  /** The event's code (RFC 4733 §3.2), sent and to be heard: an authored case's. */
  digit: Schema.optionalKey(Schema.Int)
})
export interface StreamEvent extends Schema.Schema.Type<typeof StreamEvent> {}

/** A stream's RTCP. */
export const StreamRtcp = Schema.Struct({
  packets: Schema.Int,
  interval_us_p50: Schema.optionalKey(Schema.Int)
})
export interface StreamRtcp extends Schema.Schema.Type<typeof StreamRtcp> {}

/** How far a stream's numbering leaps from where the time puts it, either way, under the same SSRC. */
export const Continues = Schema.Struct({
  timestamp_leap_us: Schema.optionalKey(Schema.Int),
  sequence_leap: Schema.optionalKey(Schema.Int)
})
export interface Continues extends Schema.Schema.Type<typeof Continues> {}

/** How much of a stream is to be heard: all of it, none of it, or shown and never judged. */
export const Hears = Schema.Literals(["all", "nothing", "any"])
export type Hears = typeof Hears.Type

/** What a stream's listener must hear of it, and the socket of its leg it must arrive on, `own` the leg's own, any where absent. */
export const Expect = Schema.Struct({
  heard: Hears,
  on: Schema.optionalKey(Schema.String)
})
export interface Expect extends Schema.Schema.Type<typeof Expect> {}

/**
 * How an authored stream is played, and what of it must be heard (§12.2). Absent: from the leg's
 * own socket, in place of what the leg plays, under a numbering of its own, all of it heard.
 */
export const StreamPlay = Schema.Struct({
  socket: Schema.optionalKey(Schema.String),
  /** Beside what the leg's other sockets play, where it would replace it. */
  beside: Schema.optionalKey(Schema.Boolean),
  /** In the numbering of the leg's latest earlier stream of the same `ssrc`, but for the leaps stated. */
  continues: Schema.optionalKey(Continues),
  /** The marker of its first packet. */
  marker: Schema.optionalKey(Schema.Boolean),
  expect: Schema.optionalKey(Expect)
})
export interface StreamPlay extends Schema.Schema.Type<typeof StreamPlay> {}

/** A further RTP socket of a leg's party; a stranger's is stated by no description and must be sent nothing. */
export const LegSocket = Schema.Struct({
  name: Schema.String,
  stranger: Schema.optionalKey(Schema.Boolean)
})
export interface LegSocket extends Schema.Schema.Type<typeof LegSocket> {}

/** What an authored case states of one leg's media. */
export const LegMedia = Schema.Struct({
  leg: Schema.String,
  sockets: Schema.optionalKey(Schema.Array(LegSocket)),
  /** What the system sends the leg never leaps under one SSRC (RFC 3550 §5.1). */
  clean_numbering: Schema.optionalKey(Schema.Boolean)
})
export interface LegMedia extends Schema.Schema.Type<typeof LegMedia> {}

/** One RTP stream on one leg. */
export const MediaStream = Schema.Struct({
  leg: Schema.String,
  /** The leg's actor (`peer`): the replay plays it; the system under test (`sut`): the replay receives it. */
  sender: Side,
  /** The flows document's stream it was cut from; absent on an authored case. */
  observed: Schema.optionalKey(ObservedStream),
  ssrc: Schema.Int,
  replaces_ssrc: Schema.optionalKey(Schema.Int),
  start: StreamStart,
  span_us: Schema.Int,
  packets: Schema.Int,
  payload_types: Schema.Array(StreamPayload),
  interval_us_p50: Schema.optionalKey(Schema.Int),
  timestamp_step: Schema.optionalKey(Schema.Int),
  talkspurts: Schema.Array(Talkspurt),
  markers_us: Schema.optionalKey(Schema.Array(Schema.Int)),
  telephone_events: Schema.optionalKey(Schema.Array(StreamEvent)),
  rtcp: Schema.optionalKey(StreamRtcp),
  play: Schema.optionalKey(StreamPlay)
})
export interface MediaStream extends Schema.Schema.Type<typeof MediaStream> {}

/** The media of a case: its streams, ordered by first packet, and what an authored one states of its legs. */
export const CaseMedia = Schema.Struct({
  streams: Schema.Array(MediaStream),
  legs: Schema.optionalKey(Schema.Array(LegMedia))
})
export interface CaseMedia extends Schema.Schema.Type<typeof CaseMedia> {}
