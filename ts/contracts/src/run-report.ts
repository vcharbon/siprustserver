/**
 * The RUN REPORT, `sip.run-report/1`: one run set's calls, each as the
 * compare report's own cell (`compare-report.ts`), so a call reads the same in
 * a report of one run and in a comparison of two. The JSON Schema published
 * beside it (`schemas/run-report.schema.json`) is generated from
 * {@link RunReport}, whose annotations say what each field means.
 */
import * as Schema from "effect/Schema"
import { Cell, CellComponent, Side } from "./compare-report.js"

/** The version every document of this format carries; a change of shape is a new version. */
export const SCHEMA_VERSION = "sip.run-report/1"

export const Source = Schema.Literals(["runs", "summaries"]).annotate({
  description: "What the calls were read off: `runs`, the store's run rows and results; `summaries`, what a " +
    "citation kept of a run whose row is gone. Summarised cells hold verdicts, steps and main errors, " +
    "never a bless class, an accepted count or a ladder."
})
export type Source = typeof Source.Type

export const Run = Schema.Struct({
  id: Schema.Int.annotate({ description: "The run's number." }),
  capture: Schema.String.annotate({ description: "The capture it replayed." }),
  lane: Schema.String.annotate({ description: "The lane it ran on." }),
  setKind: Schema.String.annotate({
    description: "Which of the capture's cases it ran: `full`, all those its cut holds; `cases`, the ones named."
  }),
  status: Schema.String.annotate({
    description: "How it ended: `done`; `no-cases`, the cut holds none to run; `error`, its capture had no usable " +
      "cut or its calls did not all run; `interrupted`, it was stopped."
  }),
  env: Schema.NullOr(Schema.String).annotate({ description: "The environment it ran from; null where not recorded." }),
  branch: Schema.NullOr(Schema.String).annotate({ description: "The branch it ran on; null where not recorded." }),
  code: Schema.Array(CellComponent).annotate({ description: "The code it ran; empty where not recorded." }),
  sweepId: Schema.NullOr(Schema.Int).annotate({ description: "The sweep it belongs to." }),
  jobId: Schema.NullOr(Schema.Int).annotate({ description: "The job that ran it." }),
  startedAt: Schema.String.annotate({ description: "When it started." }),
  finishedAt: Schema.NullOr(Schema.String).annotate({ description: "When it ended; null while it runs, or where it never closed." }),
  cases: Schema.Int.annotate({ description: "How many cases it ran." }),
  failed: Schema.Int.annotate({ description: "How many did not pass." }),
  citedBy: Schema.Array(Schema.String).annotate({
    description: "The records citing it; empty where none does, or where `source` does not say."
  })
}).annotate({ description: "One run of the set: one capture on one lane." })
export interface Run extends Schema.Schema.Type<typeof Run> {}

export const Counts = Schema.Struct({
  calls: Schema.Int.annotate({ description: "All of them." }),
  passed: Schema.Int.annotate({ description: "Those whose cell passed." }),
  failed: Schema.Int.annotate({ description: "Those whose cell did not." }),
  skipped: Schema.Int.annotate({ description: "Those that did not run: their document blocks the lane." })
}).annotate({ description: "How the set's calls ended." })
export interface Counts extends Schema.Schema.Type<typeof Counts> {}

export const Call = Schema.Struct({
  capture: Schema.String.annotate({ description: "The capture it was cut from." }),
  caseId: Schema.String.annotate({ description: "Its case id in that capture." }),
  cell: Cell
}).annotate({ description: "One call of the set, at the latest run holding it." })
export interface Call extends Schema.Schema.Type<typeof Call> {}

export const RunReport = Schema.Struct({
  schema_version: Schema.Literal(SCHEMA_VERSION).annotate({ description: "The format and its version; a change of shape is a new version." }),
  selector: Schema.String.annotate({ description: "The selector as typed." }),
  source: Source,
  headline: Schema.String.annotate({ description: "The counts as one sentence." }),
  runs: Schema.Array(Run).annotate({ description: "The newest runs of the set, as many as the reader lists." }),
  total: Schema.Int.annotate({ description: "How many runs the set holds." }),
  side: Side.annotate({ description: "The set as a comparison states one of its sides." }),
  counts: Counts,
  calls: Schema.Array(Call).annotate({ description: "Every call of the set." })
}).annotate({ description: "One run set: how each of its calls ended." })
export interface RunReport extends Schema.Schema.Type<typeof RunReport> {}

/** A document of this format, or a `SchemaError` saying where it is not one. */
export const decode = Schema.decodeUnknownSync(RunReport)
