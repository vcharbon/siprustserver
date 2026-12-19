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
  packets: Schema.Int
})
export interface StreamEvent extends Schema.Schema.Type<typeof StreamEvent> {}

/** A stream's RTCP. */
export const StreamRtcp = Schema.Struct({
  packets: Schema.Int,
  interval_us_p50: Schema.optionalKey(Schema.Int)
})
export interface StreamRtcp extends Schema.Schema.Type<typeof StreamRtcp> {}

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
  rtcp: Schema.optionalKey(StreamRtcp)
})
export interface MediaStream extends Schema.Schema.Type<typeof MediaStream> {}

/** The media of a case: its streams, ordered by first packet. */
export const CaseMedia = Schema.Struct({
  streams: Schema.Array(MediaStream)
})
export interface CaseMedia extends Schema.Schema.Type<typeof CaseMedia> {}
