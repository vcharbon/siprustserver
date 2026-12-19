/**
 * A call's media in the flows document, mirroring `sip_pcap::doc::media`
 * (ADR-0077 §7): one entry per RTP stream, its figures and its screening by
 * the media rules, never the payload and no payload hash. Every instant is in
 * microseconds after the group's `t0_us`, negative before it.
 *
 * Decoded leniently, as the rest of the flows document is: an optional field
 * is omitted when absent, a collection when empty.
 */
import * as Schema from "effect/Schema"

/** Which end of the dialog seen at its hop stated a stream's description. */
export const Author = Schema.Literals(["caller", "callee"])
export type Author = typeof Author.Type

/** Which of a stream's addresses a description in force at its first packet states. */
export const AnnouncedBy = Schema.Literals(["source", "destination", "both"])
export type AnnouncedBy = typeof AnnouncedBy.Type

/** One payload type of a stream: its packets, its first and its last. */
export const PayloadType = Schema.Struct({
  pt: Schema.Int,
  packets: Schema.Int,
  first_us: Schema.Int,
  last_us: Schema.Int
})
export interface PayloadType extends Schema.Schema.Type<typeof PayloadType> {}

/** Figures over a stream's packet intervals, nearest rank, in microseconds. */
export const Intervals = Schema.Struct({
  p10: Schema.Int,
  p50: Schema.Int,
  p90: Schema.Int,
  p99: Schema.Int,
  max: Schema.Int
})
export interface Intervals extends Schema.Schema.Type<typeof Intervals> {}

/**
 * A stream's numbering (RFC 3550 appendix A.3): the packets it expected that
 * the capture did not see, and the packets behind the highest number seen.
 */
export const Sequence = Schema.Struct({ lost: Schema.Int, reordered: Schema.Int })
export interface Sequence extends Schema.Schema.Type<typeof Sequence> {}

/** One RFC 4733 event: its RTP timestamp, its first packet and its packets. A record keeps no payload, so no code, duration or end bit. */
export const TelephoneEvent = Schema.Struct({
  timestamp: Schema.Int,
  at_us: Schema.Int,
  packets: Schema.Int
})
export interface TelephoneEvent extends Schema.Schema.Type<typeof TelephoneEvent> {}

/** A silence of a stream's sender, ended by the packet at `at_us`. */
export const Gap = Schema.Struct({ at_us: Schema.Int, silent_ms: Schema.Int })
export interface Gap extends Schema.Schema.Type<typeof Gap> {}

/** The RTCP a stream's SSRC sent from its source's host. */
export const Rtcp = Schema.Struct({
  packets: Schema.Int,
  /** The packet types its compounds carried, of 192 to 223, ascending. */
  types: Schema.Array(Schema.Int),
  /** The median time between two compounds; absent for one compound. */
  interval_us_p50: Schema.optionalKey(Schema.Int)
})
export interface Rtcp extends Schema.Schema.Type<typeof Rtcp> {}

/** Whether a stream is fit to replay, by the media rules' screening. */
export const Fitness = Schema.Literals(["fit", "fit_with_notes", "unfit"])
export type Fitness = typeof Fitness.Type

/** Whether the pass-through rule judged a stream: a pair of an element's ports in force while it lasts names it, or none could be derived. */
export const PassThrough = Schema.Literals(["applied", "no_pair"])
export type PassThrough = typeof PassThrough.Type

/** The media rules' verdict on one stream; `kinds` counts each kind of finding (`<rule token>/<kind>`). */
export const StreamScreening = Schema.Struct({
  fitness: Fitness,
  pass_through: PassThrough,
  /** The capture misses the opening of the stream's hop: its packets before the first exchange answered there were not judged against the signalling. */
  start_unseen: Schema.optionalKey(Schema.Boolean),
  kinds: Schema.optionalKey(Schema.Record(Schema.String, Schema.Int))
})
export interface StreamScreening extends Schema.Schema.Type<typeof StreamScreening> {}

/** One RTP stream: a source, a destination and an SSRC, attached to the description that stated it. */
export const Stream = Schema.Struct({
  /** The leg whose description the stream is attached to: an index into the document's `legs`. */
  leg: Schema.Int,
  /** The hop of that leg the description was seen at: an index into its `hops`. */
  hop: Schema.Int,
  /** The end of the dialog at that hop that stated it; absent when the hop shows no initial INVITE. */
  author: Schema.optionalKey(Author),
  announced_by: AnnouncedBy,
  /** `"ip:port"`, IPv6 bracketed, as `msgs[].src` is written. */
  src: Schema.String,
  dst: Schema.String,
  ssrc: Schema.Int,
  /** Its RTP packets, the capture's copies of one counted once. */
  packets: Schema.Int,
  first_us: Schema.Int,
  last_us: Schema.Int,
  /** Its first packet against its leg's first 2xx to the initial INVITE: negative for early media; absent when the capture misses the opening of its hop. */
  after_answer_us: Schema.optionalKey(Schema.Int),
  /** In the order the stream first carried each. */
  payload_types: Schema.Array(PayloadType),
  interval_us: Schema.optionalKey(Intervals),
  /** The commonest RTP timestamp step between two consecutive packets of its first payload type. */
  timestamp_step: Schema.optionalKey(Schema.Int),
  sequence: Sequence,
  capture_dups: Schema.optionalKey(Schema.Int),
  /** The packets after the first with the marker bit set, not telephone events. */
  markers_us: Schema.optionalKey(Schema.Array(Schema.Int)),
  telephone_events: Schema.optionalKey(Schema.Array(TelephoneEvent)),
  gaps: Schema.optionalKey(Schema.Array(Gap)),
  /** The SSRC of the stream it took over its source and destination from. */
  ssrc_change: Schema.optionalKey(Schema.Int),
  rtcp: Schema.optionalKey(Rtcp),
  screening: StreamScreening
})
export interface Stream extends Schema.Schema.Type<typeof Stream> {}

/**
 * How much of a call's negotiation of its media the capture shows: `none` (no description, no rule
 * against the signalling ran), `read` (every hop from its initial INVITE on), `start_unseen` (a hop
 * negotiated without its initial INVITE in the capture: judged on what the capture shows).
 */
export const Signalled = Schema.Literals(["none", "read", "start_unseen"])
export type Signalled = typeof Signalled.Type

/** The media rules' verdict on one call: its streams by fitness and the occurrences of each kind of finding. */
export const CallScreening = Schema.Struct({
  signalled: Signalled,
  fit: Schema.Int,
  fit_with_notes: Schema.Int,
  unfit: Schema.Int,
  /** Per kind, its occurrences over the call, on a stream or not. */
  kinds: Schema.optionalKey(Schema.Record(Schema.String, Schema.Int)),
  /** Per kind, its occurrences on no stream. */
  elsewhere: Schema.optionalKey(Schema.Record(Schema.String, Schema.Int))
})
export interface CallScreening extends Schema.Schema.Type<typeof CallScreening> {}

/** The media of one call. */
export const CallMedia = Schema.Struct({
  /** One per RTP stream, ordered by its first packet. */
  streams: Schema.optionalKey(Schema.Array(Stream)),
  screening: CallScreening,
  /** The call's RTCP compounds whose SSRC sent no RTP in the call. */
  rtcp_without_stream: Schema.optionalKey(Schema.Int),
  /** The call's datagrams `rtp-wire` reads as neither RTP nor RTCP. */
  unreadable: Schema.optionalKey(Schema.Int)
})
export interface CallMedia extends Schema.Schema.Type<typeof CallMedia> {}
