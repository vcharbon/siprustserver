/**
 * The post-run confrontation records: `confrontation.ndjson` (one flat object
 * per confronted difference, every key always present, jq-friendly) and
 * `classification.json` (the per-run classification summary) — both written
 * beside the run bundle by the driver, never by the interpreter.
 *
 * The record's key set and the `class` vocabulary are the delta-record contract
 * the triage tooling groups on: `signature` is the stable grouping key,
 * independent of capture, values and header casing.
 *
 * TS-owned, unlike its sibling modules: the confrontation runs post-run in
 * TypeScript, so no Rust struct mirrors these records — this module IS the
 * contract, and it lives here so both workspaces decode through one copy.
 */
import * as Schema from "effect/Schema"
import { format, formatLine } from "./canonical.js"
import { STRICT } from "./strict.js"

export const RecordClass = Schema.Literals(["accepted", "known-bug", "declared", "unlisted", "unknown"]).annotate({
  description: "What the lane's rules make of the difference. Three pass: `accepted`, a rule names it and the lane " +
    "accepts it for good; `known-bug`, a rule names it and the lane tolerates it against a ticket; " +
    "`declared`, the system declares the header change in its header-delta file. Two do not: " +
    "`unlisted`, a rule names it and no list of the lane classes that rule; `unknown`, no rule names " +
    "it. Either fails an enforcing run; on a header or a body, it also fails the cell of any run where " +
    "the deployment gates them."
})
export type RecordClass = typeof RecordClass.Type

export const ConfrontMode = Schema.Literals(["record", "enforce"]).annotate({
  description: "Whether the classification decides the cell: `enforce` fails a cell whose summary does not pass; " +
    "`record` writes it down and leaves the cell to the verdict, the RFC audit and the deployment's " +
    "gates, which may fail it on a header or a body row."
})
export type ConfrontMode = typeof ConfrontMode.Type

export const ConfrontationRecord = Schema.Struct({
  lane: Schema.String.annotate({ description: "The lane whose rule lists decided `class`." }),
  capture: Schema.String.annotate({ description: "The capture the case was cut from; empty for an authored document." }),
  case: Schema.String.annotate({ description: "The document's case id." }),
  run: Schema.Int.annotate({ description: "Repetition of the case within one campaign, from 0." }),
  step: Schema.String.annotate({
    description: "The flow step the difference was seen at; empty where it belongs to none."
  }),
  kind: Schema.Literals(["header", "shape", "body"]).annotate({
    description: "What differs: `header`, one header's values; `shape`, the exchange itself (a message more, " +
      "fewer, or another than the document's); `body`, a body or one line of a session description."
  }),
  signature: Schema.String.annotate({
    description: "What differs without its values: the key to group on, the same in every capture and run. " +
      "`header:<name>:<scope>`, `body:<media type>:<scope>`, `body:sdp:<section>:<line>:<scope>` or " +
      "`shape:<what>[:<scope>]`, <scope> being the row's `scope` and <what> one of `extra-message:<M>`, " +
      "`missing-message:<M>`, " +
      "`status-substitution:<a>-><b>`, `method-substitution:<a>-><b>`, `serviced-stray:<M>:<action>` " +
      "(an unscripted request the leg answered: `auto-reacted`, or `cseq-skip` / `cseq-backwards` where its " +
      "CSeq is wrong), `trying-omitted`, `repeated-request:<M>:<copies>` or " +
      "`retransmission:<M>:2xx`."
  }),
  name: Schema.String.annotate({ description: "The header's name, a body's media type; empty for a shape." }),
  scope: Schema.String.annotate({
    description: "The message it was seen on: `initial-invite`, `request:<M>`, `request:<M>:in-dialog` or " +
      "`response:<status>:<M>`; empty where none is pinned."
  }),
  captured: Schema.Array(Schema.String).annotate({
    description: "What the capture shows; empty where it shows nothing. A `shape` row repeats its shape here and " +
      "leaves `replayed` empty, but for `retransmission` (each side's count) and `trying-omitted`."
  }),
  replayed: Schema.Array(Schema.String).annotate({ description: "What the system sent in the run; empty where it sent nothing." }),
  inbound: Schema.Boolean.annotate({
    description: "On a header: whether the capture shows it arriving at the system too, in which case the system " +
      "may be relaying it rather than writing it."
  }),
  added: Schema.Array(Schema.String).annotate({
    description: "On a header read as a set (`Allow`, `Supported`): the members only the run has."
  }),
  removed: Schema.Array(Schema.String).annotate({ description: "On such a header: the members only the capture has." }),
  class: RecordClass,
  rule: Schema.String.annotate({ description: "The rule that names the difference; empty where none does." }),
  ticket: Schema.String.annotate({
    description: "The ticket a `known-bug` or a `declared` row waits on; empty otherwise."
  })
}).annotate({
  description: "One difference between what the system sent in the run and what the capture shows at the same " +
    "step, one JSON object per line of `confrontation.ndjson`. Every key is on every line, so `jq " +
    "'select(.class==\"unknown\") | .signature'` misses none. A header is compared item by item, addresses and " +
    "access networks as parsed, any other item as written: a difference of case or spacing inside one is a " +
    "difference too, for a rule to name, never for a wider comparison to hide."
})
export interface ConfrontationRecord extends Schema.Schema.Type<typeof ConfrontationRecord> {}

export const ClassificationSummary = Schema.Struct({
  case: Schema.String.annotate({ description: "The document's case id." }),
  lane: Schema.String.annotate({ description: "The lane whose rule lists classed them." }),
  mode: ConfrontMode,
  records: Schema.Int.annotate({ description: "All the differences." }),
  accepted: Schema.Int.annotate({ description: "Those a rule names and the lane accepts for good." }),
  known_bug: Schema.Int.annotate({ description: "Those the lane tolerates against a ticket." }),
  declared: Schema.optionalKey(Schema.Int.annotate({
    description: "Those the system declares in its header-delta file; absent on a summary older than the class."
  })),
  unlisted: Schema.Int.annotate({
    description: "Those a rule names and no list of the lane classes; `mode` says what they do to the cell."
  }),
  unknown: Schema.Int.annotate({ description: "Those no rule names; `mode` says what they do to the cell." }),
  compared: Schema.Int.annotate({
    description: "Messages received from the system and compared with the captured one of their step."
  }),
  unreferenced: Schema.Int.annotate({
    description: "Messages received and compared with NOTHING, for want of a captured one: never read them as " +
      "verified."
  }),
  passed: Schema.Boolean.annotate({
    description: "Whether no difference is `unlisted` or `unknown`. Not whether the cell passed: the verdict and " +
      "the RFC audit decide that too."
  })
}).annotate({
  description: "What `classification.json` states of a cell: how many differences of each class its " +
    "`confrontation.ndjson` holds."
})
export interface ClassificationSummary extends Schema.Schema.Type<typeof ClassificationSummary> {}

export const decodeConfrontationRecordSync = Schema.decodeUnknownSync(ConfrontationRecord, STRICT)
export const decodeClassificationSummarySync = Schema.decodeUnknownSync(ClassificationSummary, STRICT)

/** One NDJSON line, sorted keys, no trailing newline — the caller owns `\n`. */
export const emitConfrontationRecord = (value: ConfrontationRecord): string =>
  formatLine(Schema.encodeUnknownSync(ConfrontationRecord, STRICT)(value))

export const emitClassificationSummary = (value: ClassificationSummary): string =>
  format(Schema.encodeUnknownSync(ClassificationSummary, STRICT)(value))

/** Every record of one `confrontation.ndjson` text, blank lines skipped. */
export const parseConfrontationLines = (text: string): ReadonlyArray<ConfrontationRecord> =>
  text
    .split("\n")
    .filter((line) => line.trim().length > 0)
    .map((line) => decodeConfrontationRecordSync(JSON.parse(line) as unknown))

/** Whether a class is `accepted`, `known-bug` or `declared`: a difference a lane rule or declaration answers for. */
export const classPasses = (cls: RecordClass): boolean => cls === "accepted" || cls === "known-bug" || cls === "declared"

/** Whether a record's class passes ({@link classPasses}). */
export const recordPasses = (record: ConfrontationRecord): boolean => classPasses(record.class)

/** The header rows no lane rule or declaration answers for, in record order. */
export const failingHeaders = (records: ReadonlyArray<ConfrontationRecord>): ReadonlyArray<ConfrontationRecord> =>
  records.filter((r) => r.kind === "header" && !recordPasses(r))

/** The classification verdict: no record is `unlisted` or `unknown`. */
export const recordsPass = (records: ReadonlyArray<ConfrontationRecord>): boolean => records.every(recordPasses)

/** The signature prefix of every session-description row, `body:sdp:<section>:<line>:<scope>`. */
export const SDP_SIGNATURE_PREFIX = "body:sdp:"

/** The session-description rows no lane rule answers for, in record order. */
export const failingSdp = (records: ReadonlyArray<ConfrontationRecord>): ReadonlyArray<ConfrontationRecord> =>
  records.filter((r) => r.signature.startsWith(SDP_SIGNATURE_PREFIX) && !recordPasses(r))

/**
 * The records ordered by the flow step each was observed at, `steps` being
 * the document's step ids in flow order; a record at a step `steps` does not
 * name, or at none, sorts after every placed one. Stable: records of one step
 * keep their order.
 */
export const inStepOrder = (
  records: ReadonlyArray<ConfrontationRecord>,
  steps: ReadonlyArray<string>
): ReadonlyArray<ConfrontationRecord> => {
  const rank = new Map(steps.map((step, at) => [step, at]))
  const of = (record: ConfrontationRecord): number => rank.get(record.step) ?? Number.MAX_SAFE_INTEGER
  return records.map((record, at) => ({ record, at }))
    .sort((a, b) => of(a.record) - of(b.record) || a.at - b.at)
    .map(({ record }) => record)
}
