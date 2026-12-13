/**
 * The RFC-violation census report (`sipflow --rfc-census`), mirroring
 * `sip_pcap::rfc`'s report types: one hit per rule a detector decided off the
 * wire, plus the tallies of the sweep that found them.
 *
 * Hand-mirrored, as `./lint.ts` is: the report derives `Serialize` alone
 * upstream, so no published JSON Schema pins it and the struct declarations are
 * the only source of truth.
 *
 * An unknown field is a LOAD failure and not a shrug: it means the detector
 * moved ahead of this consumer, and a reader that ignored the difference would
 * decide off a shape it does not understand.
 *
 * A rule the report does not NAME is the opposite case and is stated, not
 * refused: the vocabulary grows, and a run taken before a rule existed measured
 * it nowhere. What that costs is the reader's to weigh — see
 * {@link measuredRules} — because only the reader knows which rules it acts on.
 */
import * as Schema from "effect/Schema"
import { STRICT } from "./strict.js"
import { RFC_RULES, type RfcRule } from "./violation.js"

/** What every hit states, whichever rule decided it. */
const HitHead = {
  /** Path of the flows document the sweep read. */
  document: Schema.String,
  /** The source capture's file name — the key every consumer records against. */
  capture: Schema.String,
  group: Schema.Int,
  leg: Schema.Int,
  call_id: Schema.String,
  /** The charged endpoint, `ip:port`. */
  emitter: Schema.String,
  /**
   * The census's own group-topology reading of the emitter's side. EVIDENCE: a
   * consumer that owns a deployment's address set places the endpoint from
   * that, never from this.
   */
  emitter_role: Schema.Literals(["platform", "peer", "undetermined"]),
  /**
   * The side the SUT set stated to `sipflow --rfc --sut` placed the emitter
   * on. Present only on a review taken with a stated set; a sweep carries none.
   */
  side: Schema.optionalKey(Schema.Literals(["platform", "peer"])),
  taker: Schema.String,
  cseq: Schema.Int,
  relayed: Schema.Boolean,
  /**
   * The originated hit this one carries on, where the emitter relayed onward a
   * violation another leg of the same call shows committed first: that hit's
   * leg, anchor message and charged endpoint. Absent on an originated hit.
   */
  relays: Schema.optionalKey(Schema.Struct({ leg: Schema.Int, anchor_msg: Schema.Int, emitter: Schema.String })),
  /**
   * Index into the leg's messages of the message the decision rests on, the
   * same for every rule. Absent from a report taken before it was stated.
   */
  anchor_msg: Schema.optionalKey(Schema.Int)
}

/** `no-200-after-cancel`: the CANCEL taken and the 2xx sent after it. */
export const CancelHit = Schema.Struct({
  ...HitHead,
  rule: Schema.Literal("no-200-after-cancel"),
  cancel_msg: Schema.Int,
  cancel_hop: Schema.Int,
  cancel_ts_us: Schema.Int,
  response_msg: Schema.Int,
  response_hop: Schema.Int,
  response_ts_us: Schema.Int,
  status: Schema.Int,
  gap_us: Schema.Int
})
export interface CancelHit extends Schema.Schema.Type<typeof CancelHit> {}

/** `unacked-reliable-provisional`: the provisional taken and never PRACKed. */
export const UnackedHit = Schema.Struct({
  ...HitHead,
  rule: Schema.Literal("unacked-reliable-provisional"),
  provisional_msg: Schema.Int,
  provisional_hop: Schema.Int,
  provisional_ts_us: Schema.Int,
  rseq: Schema.Int,
  status: Schema.Int,
  window_us: Schema.Int,
  /** When the UAC's own CANCEL of the INVITE left, where before the provisional arrived. */
  cancel_ts_us: Schema.optionalKey(Schema.Int),
  /** The status of the INVITE's first final at the UAC, and when it arrived. */
  final_status: Schema.optionalKey(Schema.Int),
  final_ts_us: Schema.optionalKey(Schema.Int)
})
export interface UnackedHit extends Schema.Schema.Type<typeof UnackedHit> {}

/** `no-ack-to-dialog-creating-2xx`: the 2xx taken and never ACKed. */
export const NoAckHit = Schema.Struct({
  ...HitHead,
  rule: Schema.Literal("no-ack-to-dialog-creating-2xx"),
  final_msg: Schema.Int,
  final_hop: Schema.Int,
  final_ts_us: Schema.Int,
  to_tag: Schema.String,
  status: Schema.Int,
  retransmits: Schema.Int,
  window_us: Schema.Int,
  emitter_window_us: Schema.Int,
  /** Absent where the dialog was never torn down at this vantage. */
  bye_after_us: Schema.optionalKey(Schema.Int),
  bye_by: Schema.optionalKey(Schema.String)
})
export interface NoAckHit extends Schema.Schema.Type<typeof NoAckHit> {}

/** `no-cancel-after-final`: the final taken and ACKed, and the CANCEL sent after it. */
export const LateCancelHit = Schema.Struct({
  ...HitHead,
  rule: Schema.Literal("no-cancel-after-final"),
  cancel_msg: Schema.Int,
  cancel_hop: Schema.Int,
  cancel_ts_us: Schema.Int,
  invite_msg: Schema.Int,
  invite_hop: Schema.Int,
  invite_ts_us: Schema.Int,
  final_msg: Schema.Int,
  final_hop: Schema.Int,
  final_ts_us: Schema.Int,
  final_status: Schema.Int,
  ack_msg: Schema.Int,
  ack_hop: Schema.Int,
  ack_ts_us: Schema.Int,
  since_final_us: Schema.Int
})
export interface LateCancelHit extends Schema.Schema.Type<typeof LateCancelHit> {}

/**
 * `second-answer-repeats-the-first`: the binding description the dialog
 * already carried from its sender (an answer, or a reliable provisional's
 * PRACKed offer), and the second one that states another transport plan.
 */
export const SecondAnswerHit = Schema.Struct({
  ...HitHead,
  rule: Schema.Literal("second-answer-repeats-the-first"),
  second_answer_msg: Schema.Int,
  second_answer_hop: Schema.Int,
  second_answer_ts_us: Schema.Int,
  offer_msg: Schema.Int,
  first_answer_msg: Schema.Int,
  /** Each answer's plan: the session `c=`, then one row per stream. */
  first_plan: Schema.Array(Schema.String),
  second_plan: Schema.Array(Schema.String)
})
export interface SecondAnswerHit extends Schema.Schema.Type<typeof SecondAnswerHit> {}

/** `unacked-invite-non-2xx-final`: the non-2xx final taken and never ACKed on its INVITE's branch. */
export const UnackedRejectHit = Schema.Struct({
  ...HitHead,
  rule: Schema.Literal("unacked-invite-non-2xx-final"),
  reject_msg: Schema.Int,
  reject_hop: Schema.Int,
  reject_ts_us: Schema.Int,
  status: Schema.Int,
  invite_msg: Schema.Int,
  branch: Schema.String,
  window_us: Schema.Int,
  /** Where the UAC's ACK on the branch went instead of the INVITE's destination. */
  ack_sent_to: Schema.optionalKey(Schema.String)
})
export interface UnackedRejectHit extends Schema.Schema.Type<typeof UnackedRejectHit> {}

/** The rules whose evidence this mirror models field by field. */
const MODELLED = [
  "no-200-after-cancel",
  "unacked-reliable-provisional",
  "no-ack-to-dialog-creating-2xx",
  "no-cancel-after-final",
  "second-answer-repeats-the-first",
  "unacked-invite-non-2xx-final"
] as const satisfies ReadonlyArray<RfcRule>

/** Every other rule of the vocabulary. */
const UNMODELLED = RFC_RULES.filter(
  (rule): rule is Exclude<RfcRule, (typeof MODELLED)[number]> =>
    !(MODELLED as ReadonlyArray<string>).includes(rule)
)

/**
 * A hit of any other rule: the head every hit states, and its evidence carried
 * as the detector wrote it — a reader acts on the head and `anchor_msg` alone.
 */
export const OtherHit = Schema.StructWithRest(
  Schema.Struct({ ...HitHead, rule: Schema.Literals(UNMODELLED) }),
  [Schema.Record(Schema.String, Schema.Unknown)]
)
export type OtherHit = typeof OtherHit.Type

/** One hit, internally tagged on `rule`. */
export const CensusHit = Schema.Union([
  CancelHit,
  UnackedHit,
  NoAckHit,
  LateCancelHit,
  SecondAnswerHit,
  UnackedRejectHit,
  OtherHit
])
export type CensusHit = typeof CensusHit.Type

/** What one rule found across the whole sweep. */
export const RuleTally = Schema.Struct({
  hits: Schema.Int,
  documents: Schema.Int,
  occasions: Schema.Int,
  decided: Schema.Int,
  by_role: Schema.Record(Schema.String, Schema.Int),
  /** Hits by stated side; present only when the run stated a SUT set. */
  by_side: Schema.optionalKey(Schema.Record(Schema.String, Schema.Int)),
  relayed: Schema.Int,
  buckets: Schema.Record(Schema.String, Schema.Int)
})
export interface RuleTally extends Schema.Schema.Type<typeof RuleTally> {}

/** The messages the extraction set aside for one refusal reason key, summed over the documents. */
export const SetAsideTally = Schema.Struct({
  messages: Schema.Int,
  /** The captures carrying at least one of those messages, each once. */
  captures: Schema.Array(Schema.String)
})
export interface SetAsideTally extends Schema.Schema.Type<typeof SetAsideTally> {}

/** One document the sweep could not read, and why. */
export const CensusFailure = Schema.Struct({
  document: Schema.String,
  reason: Schema.String
})
export interface CensusFailure extends Schema.Schema.Type<typeof CensusFailure> {}

/**
 * One sweep, modelled in full.
 *
 * `rules` is PARTIAL over the vocabulary: a run states a tally for each rule its
 * detector held, and a rule minted after the sweep has no line here. An unknown
 * rule is still refused, and so is a malformed tally.
 */
export const CensusReport = Schema.Struct({
  documents: Schema.Int,
  /** The captures the sweep covered, each once. Absent from a report taken before it was stated. */
  captures: Schema.optionalKey(Schema.Array(Schema.String)),
  groups: Schema.Int,
  legs: Schema.Int,
  /** The legs judged on one message only: their opening request was set aside. Absent when none. */
  one_message_legs: Schema.optionalKey(Schema.Int),
  messages: Schema.Int,
  rules: Schema.Record(Schema.Literals(RFC_RULES), Schema.optionalKey(RuleTally)),
  /** The messages the documents' extraction refused, by refusal reason key. Absent when none. */
  parse_failed_by_reason: Schema.optionalKey(Schema.Record(Schema.String, SetAsideTally)),
  /** The messages read with a failed header reading, by its reason key. Absent when none. */
  header_failed_by_reason: Schema.optionalKey(Schema.Record(Schema.String, SetAsideTally)),
  hits: Schema.Array(CensusHit),
  failures: Schema.Array(CensusFailure),
  /** The SUT set every hit's `side` was placed by; absent on a sweep. */
  sut: Schema.optionalKey(
    Schema.Struct({
      addresses: Schema.Array(Schema.String),
      decided_by: Schema.Literals(["stated", "mint-point"])
    })
  )
})
export interface CensusReport extends Schema.Schema.Type<typeof CensusReport> {}

/**
 * The rules this run measured. A rule absent from it was measured NOWHERE, which
 * on the hit list reads exactly like a corpus that carries none of it — so a
 * consumer that acts on a rule's zero asks this first.
 */
export const measuredRules = (report: CensusReport): ReadonlySet<RfcRule> =>
  new Set(RFC_RULES.filter((rule) => report.rules[rule] !== undefined))

export const decodeCensusReport = Schema.decodeUnknownEffect(CensusReport, STRICT)
export const decodeCensusReportSync = Schema.decodeUnknownSync(CensusReport, STRICT)
