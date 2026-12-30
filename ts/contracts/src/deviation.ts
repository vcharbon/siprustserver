/**
 * `deviations` (`PCAP2TEST_PIVOT_V3.md` §11), mirroring
 * `pivot_schema::deviation`: named, reviewed, grep-able non-compliance the
 * replay must REPRODUCE.
 *
 * Every violation lives here and nowhere else. There are no inline tier-1
 * overrides on a step, so the flow reads as intent and what breaks the rules is
 * greppable in one block. `kind` stays an OPEN token — a document naming a kind
 * a given interpreter does not implement must still parse so lint can say so.
 */
import * as Schema from "effect/Schema"
import { Computed } from "./tokens.js"

/**
 * A `cseq-override`'s value: the number to emit outright, or relative to a CSeq
 * the run observed. UNTAGGED — a number or a `{ from, delta }` object.
 */
export const CseqValue = Schema.Union([Schema.Int, Computed])
export type CseqValue = typeof CseqValue.Type

/** The kind that states a composed message's own lines, tier 1 included. */
export const STATED_LINES = "stated-lines"

/** The kind that sends a resource of the case as the whole datagram. */
export const RAW_MESSAGE = "raw-message"

/** The {@link StatedLine} name of the request or status line. */
export const START_LINE = "start-line"

/** One line of a {@link STATED_LINES} deviation: a header as the line spells it, or {@link START_LINE} and the whole first line. */
export const StatedLine = Schema.Struct({
  name: Schema.String,
  value: Schema.String
})
export interface StatedLine extends Schema.Schema.Type<typeof StatedLine> {}

/** One reproduced non-compliance. */
export const Deviation = Schema.Struct({
  id: Schema.String,
  kind: Schema.String,
  leg: Schema.optionalKey(Schema.String),
  step: Schema.optionalKey(Schema.String),
  header: Schema.optionalKey(Schema.String),
  preserve: Schema.optionalKey(Schema.Array(Schema.String)),
  retransmits: Schema.optionalKey(Schema.Int),
  races: Schema.optionalKey(Schema.String),
  value: Schema.optionalKey(CseqValue),
  /** The lines a {@link STATED_LINES} send carries in place of the stack's of those names. */
  lines: Schema.optionalKey(Schema.Array(StatedLine)),
  /** The header names a {@link STATED_LINES} send leaves out. */
  omit: Schema.optionalKey(Schema.Array(Schema.String)),
  /** The resource a {@link RAW_MESSAGE} send puts on the wire, any bytes. */
  ref: Schema.optionalKey(Schema.String)
})
export interface Deviation extends Schema.Schema.Type<typeof Deviation> {}
