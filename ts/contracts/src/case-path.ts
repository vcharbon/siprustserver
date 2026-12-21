/**
 * The pivot's `paths` (`PCAP2TEST_PIVOT_V3.md` §12.3), mirroring `pivot_schema::path`: the network an
 * authored case puts between a leg's party and the system, an ordered chain of hops the party's RTP
 * and RTCP cross and its signalling does not.
 */
import * as Schema from "effect/Schema"
import { StreamStart } from "./case-media.js"

/** An address translator, its ports preserved: the descriptions state the private address. */
export const NatHop = Schema.Struct({
  kind: Schema.Literal("nat"),
  /** Each leg's private IP address; every leg of the path leaves from one public address. */
  private: Schema.Record(Schema.String, Schema.String),
  /** It lets in only what comes from an address and port the party sent to (RFC 4787 §5). */
  filtered: Schema.optionalKey(Schema.Boolean),
  /** The instants it moves every socket to a new public port, no signalling telling of it. */
  rebinds: Schema.optionalKey(Schema.Array(StreamStart))
})
export interface NatHop extends Schema.Schema.Type<typeof NatHop> {}

/** `percent` of the packets lost, in runs of `burst`, one where absent. */
export const LossHop = Schema.Struct({
  kind: Schema.Literal("loss"),
  percent: Schema.Int,
  burst: Schema.optionalKey(Schema.Int)
})
export interface LossHop extends Schema.Schema.Type<typeof LossHop> {}

/** Every packet lost for a while, wherever the hop stands. */
export const OutageHop = Schema.Struct({
  kind: Schema.Literal("outage"),
  start: StreamStart,
  lasts_us: Schema.Int
})
export interface OutageHop extends Schema.Schema.Type<typeof OutageHop> {}

/** Each packet held for `by_us` and up to `jitter_us` more, so one may overtake another. */
export const DelayHop = Schema.Struct({
  kind: Schema.Literal("delay"),
  by_us: Schema.Int,
  jitter_us: Schema.optionalKey(Schema.Int)
})
export interface DelayHop extends Schema.Schema.Type<typeof DelayHop> {}

/** `percent` of the packets sent twice. */
export const DuplicateHop = Schema.Struct({
  kind: Schema.Literal("duplicate"),
  percent: Schema.Int
})
export interface DuplicateHop extends Schema.Schema.Type<typeof DuplicateHop> {}

/** One hop of a path. */
export const PathHop = Schema.Union([NatHop, LossHop, OutageHop, DelayHop, DuplicateHop])
export type PathHop = typeof PathHop.Type

/** What the media of each party of `legs` crosses, from the party to the system. */
export const CasePath = Schema.Struct({
  legs: Schema.Array(Schema.String),
  hops: Schema.Array(PathHop)
})
export interface CasePath extends Schema.Schema.Type<typeof CasePath> {}
