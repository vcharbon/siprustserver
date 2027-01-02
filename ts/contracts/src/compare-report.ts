/**
 * The COMPARE REPORT, `sip.compare/1`: two run sets compared as one JSON
 * object per call, jq-first. This package owns the format; the JSON Schema
 * published beside it (`schemas/compare-report.schema.json`) is generated from
 * {@link CompareReport}, whose annotations say what each field means.
 */
import * as Schema from "effect/Schema"
import { MainError } from "./main-error.js"

/** The version every document of this format carries; a change of shape is a new version. */
export const SCHEMA_VERSION = "sip.compare/1"

export const CodeReading = Schema.Literals(["same", "different", "unknown"]).annotate({
  description: "Whether the two sides ran the same code, by the fingerprint of each component's tree; `unknown` " +
    "where one was not recorded."
})
export type CodeReading = typeof CodeReading.Type

export const LaneReading = Schema.Literals(["same", "different", "unknown"]).annotate({
  description: "Whether the two sides ran on the same lane behaviour, by its hash; `unknown` where one was not " +
    "recorded."
})
export type LaneReading = typeof LaneReading.Type

export const DocumentReading = Schema.Literals(["same", "changed", "unknown"]).annotate({
  description: "Whether the two sides ran the same case document: `changed` is a new cut or an edit, and explains " +
    "a move by itself."
})
export type DocumentReading = typeof DocumentReading.Type

export const BlessClass = Schema.Literals(["clean", "known-bug", "unlisted", "unknown", "unmeasured"]).annotate({
  description: "The worst class among the cell's differences from the capture: `unknown` no rule names one, " +
    "`unlisted` no list of the lane classes one, `known-bug` one is tolerated against a ticket, `clean` " +
    "none of these; `unmeasured` where none was recorded."
})
export type BlessClass = typeof BlessClass.Type

/** The classes a compared call takes, in the order a report lists them. */
export const MOVE_CLASSES = [
  "green→red",
  "red→green",
  "red→red-moved",
  "ran→skipped",
  "skipped→ran",
  "clean→known-bug",
  "known-bug→clean",
  "unstable",
  "unchanged"
] as const

export const MoveClass = Schema.Literals(MOVE_CLASSES).annotate({
  description: "What happened to the call, the first that applies in this order: skipped on one side only " +
    "(`ran→skipped`, `skipped→ran`); the cell's pass changed (`green→red`, `red→green`); red on both " +
    "for another failure (`red→red-moved`); `clean→known-bug`, `known-bug→clean`; `unstable`, nothing " +
    "of that, but its repeats on one side disagree; `unchanged`."
})
export type MoveClass = typeof MoveClass.Type

export const SideSweep = Schema.Struct({
  id: Schema.Int.annotate({ description: "The sweep's number." }),
  universe: Schema.String.annotate({
    description: "The work list it took: `all`, `standing`, `known`, `named` or `request`."
  }),
  selection: Schema.NullOr(Schema.String).annotate({
    description: "The population it was opened with, in words; null on a sweep that did not record it."
  }),
  captures: Schema.Int.annotate({ description: "How many captures it took." })
}).annotate({ description: "A sweep the side's runs belong to." })
export interface SideSweep extends Schema.Schema.Type<typeof SideSweep> {}

export const ComponentShas = Schema.Struct({
  name: Schema.String.annotate({ description: "The repository, as the deployment calls it." }),
  shas: Schema.Array(Schema.NullOr(Schema.String)).annotate({ description: "Every commit its runs were on, `-dirty` after one whose tree differed from it; null for a run that recorded none." })
}).annotate({ description: "One repository of the side's code." })
export interface ComponentShas extends Schema.Schema.Type<typeof ComponentShas> {}

export const Side = Schema.Struct({
  selector: Schema.String.annotate({ description: "The selector as typed." }),
  runs: Schema.Int.annotate({ description: "How many runs it names." }),
  cells: Schema.Int.annotate({ description: "How many calls they hold, each at the latest run holding it." }),
  lanes: Schema.Array(Schema.String).annotate({ description: "The lanes they ran on." }),
  envs: Schema.Array(Schema.NullOr(Schema.String)).annotate({ description: "The environments they ran from; null where not recorded." }),
  branches: Schema.Array(Schema.NullOr(Schema.String)).annotate({ description: "The branches they ran on; null where not recorded." }),
  components: Schema.Array(ComponentShas).annotate({ description: "The code they ran." }),
  laneHashes: Schema.Array(Schema.NullOr(Schema.String)).annotate({ description: "The lane behaviours they ran on, by hash; null where not recorded." }),
  sweeps: Schema.Array(SideSweep).annotate({ description: "The sweeps they belong to." })
}).annotate({ description: "One of the two run sets." })
export interface Side extends Schema.Schema.Type<typeof Side> {}

export const Links = Schema.Struct({
  study: Schema.String.annotate({ description: "Its page." }),
  text: Schema.String.annotate({ description: "Its evidence as text." })
}).annotate({ description: "Where the viewer shows the call in that run." })
export interface Links extends Schema.Schema.Type<typeof Links> {}

export const KnownBug = Schema.Struct({
  rule: Schema.String.annotate({ description: "The rule." }),
  ticket: Schema.NullOr(Schema.String).annotate({ description: "The ticket it waits on." }),
  records: Schema.Int.annotate({ description: "How many differences it tolerated." })
}).annotate({ description: "One known-bug rule that tolerated differences of the cell." })
export interface KnownBug extends Schema.Schema.Type<typeof KnownBug> {}

export const CellComponent = Schema.Struct({
  name: Schema.String.annotate({ description: "The repository, as the deployment calls it." }),
  sha: Schema.NullOr(Schema.String).annotate({ description: "Its commit; null where not recorded." }),
  dirty: Schema.optionalKey(Schema.Boolean.annotate({ description: "True where its tree differed from that commit; absent where it did not, or where that was not recorded." }))
}).annotate({ description: "One repository of the code the run was on." })
export interface CellComponent extends Schema.Schema.Type<typeof CellComponent> {}

export const Repeats = Schema.Struct({
  runs: Schema.Int.annotate({ description: "How many." }),
  passed: Schema.Int.annotate({ description: "How many passed." })
}).annotate({
  description: "The side's runs of this call on the same code, document and lane, its own included. Neither 0 nor " +
    "all passing is a call that flips by itself."
})
export interface Repeats extends Schema.Schema.Type<typeof Repeats> {}

export const Cell = Schema.Struct({
  run: Schema.Int.annotate({ description: "The run's number." }),
  lane: Schema.String.annotate({ description: "The lane it ran on." }),
  env: Schema.NullOr(Schema.String).annotate({ description: "The environment it ran from; null where not recorded." }),
  branch: Schema.NullOr(Schema.String).annotate({ description: "The branch it ran on; null where not recorded." }),
  code: Schema.Array(CellComponent).annotate({ description: "The code it ran; empty where not recorded." }),
  verdict: Schema.String.annotate({
    description: "What the interpreter decided: `ok` or `failed`; `absent` where it wrote none. Not the cell's " +
      "pass: see `passed`."
  }),
  passed: Schema.Boolean.annotate({
    description: "Whether the cell passed, the lane's rules, the RFC audit and the confrontation taken in."
  }),
  repeats: Repeats,
  skipped: Schema.NullOr(Schema.String).annotate({ description: "Why the document blocks the lane; null where the call ran." }),
  failedStep: Schema.NullOr(Schema.String).annotate({ description: "The flow step the verdict failed at; null where it names none." }),
  mainError: Schema.NullOr(MainError).annotate({
    description: "What the cell leads its failure with; null where it passed or was skipped."
  }),
  bless: BlessClass,
  accepted: Schema.NullOr(Schema.Int).annotate({
    description: "How many differences from the capture the lane accepts for good; null where not recorded."
  }),
  knownBugs: Schema.NullOr(Schema.Array(KnownBug)).annotate({
    description: "The known-bug rules that tolerated some; null where the run's files are gone or were not read."
  }),
  ladder: Schema.NullOr(Schema.Array(Schema.String)).annotate({
    description: "The call as it ran, one line an event; null where the run's files are gone, or past the number " +
      "of ladders asked for."
  }),
  links: Links
}).annotate({ description: "One call in one run." })
export interface Cell extends Schema.Schema.Type<typeof Cell> {}

export const LadderDifference = Schema.Struct({
  line: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)).annotate({ description: "Its number, `m<line>` on both ladders." }),
  before: Schema.NullOr(Schema.String).annotate({ description: "What `before` shows there; null where it ended first." }),
  after: Schema.NullOr(Schema.String).annotate({ description: "What `after` shows there; null where it ended first." })
}).annotate({ description: "The first event the two ladders part at." })
export interface LadderDifference extends Schema.Schema.Type<typeof LadderDifference> {}

export const LadderDelta = Schema.Struct({
  firstDifference: Schema.NullOr(LadderDifference).annotate({ description: "Where they part; null where they are the same." }),
  differingLines: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)).annotate({ description: "How many lines of the longer one the other does not hold in order." })
}).annotate({
  description: "How the two ladders differ, leaving out the event times and the first CSeq number each party drew. " +
    "Information on the call: it never decides `class`."
})
export interface LadderDelta extends Schema.Schema.Type<typeof LadderDelta> {}

export const Call = Schema.Struct({
  alias: Schema.String.annotate({ description: "The id the call is cited by." }),
  capture: Schema.String.annotate({ description: "The capture it was cut from." }),
  caseId: Schema.String.annotate({ description: "Its case id in that capture." }),
  class: MoveClass,
  document: DocumentReading,
  code: CodeReading,
  lane: LaneReading,
  before: Cell.annotate({ description: "The call on the first side." }),
  after: Cell.annotate({ description: "The call on the second side." }),
  ref: Schema.NullOr(Schema.Array(Schema.String)).annotate({
    description: "The call as captured, one line an event; null where the store holds no document for it or it is " +
      "past the ladders asked for."
  }),
  delta: Schema.NullOr(LadderDelta).annotate({ description: "How the two runs' ladders differ; null where either was not read." })
}).annotate({ description: "One call both sides ran." })
export interface Call extends Schema.Schema.Type<typeof Call> {}

export const ClassCount = Schema.Struct({
  sameDocument: Schema.Int.annotate({
    description: "Those whose document is the same on both sides, or not known to have changed."
  }),
  documentChanged: Schema.Int.annotate({ description: "Those whose document changed: the move may be the document's." })
}).annotate({ description: "How many calls took the class." })
export interface ClassCount extends Schema.Schema.Type<typeof ClassCount> {}

export const Only = Schema.Struct({
  captures: Schema.Int.annotate({ description: "Captures the other side never ran." }),
  count: Schema.Int.annotate({ description: "Calls the other side did not run, within the captures both ran." }),
  calls: Schema.Array(Schema.String).annotate({ description: "The first of those calls, as `capture/case`." })
}).annotate({ description: "What one side alone holds, and nothing above compares." })
export interface Only extends Schema.Schema.Type<typeof Only> {}

export const CompareReport = Schema.Struct({
  schema_version: Schema.Literal(SCHEMA_VERSION).annotate({ description: "The format and its version; a change of shape is a new version." }),
  headline: Schema.String.annotate({
    description: "What the comparison may be read as, given what the two sides had in common."
  }),
  code: CodeReading.annotate({
    description: "Whether the two sides ran the same code: `same` where every compared call did, `unknown` where " +
      "one cannot tell, else `different`."
  }),
  compared: Schema.Int.annotate({ description: "Calls both sides ran." }),
  unexplained: Schema.Int.annotate({
    description: "Calls nothing but the test harness explains: the pass changed on the same code, document and " +
      "lane, or the repeats of one side disagree."
  }),
  before: Side.annotate({ description: "The first run set." }),
  after: Side.annotate({ description: "The second run set." }),
  counts: Schema.Record(MoveClass, ClassCount).annotate({ description: "How many compared calls took each class." }),
  onlyBefore: Only.annotate({ description: "What the first side alone holds." }),
  onlyAfter: Only.annotate({ description: "What the second side alone holds." }),
  calls: Schema.Array(Call).annotate({
    description: "The calls that moved, or every compared call where all were asked for."
  })
}).annotate({ description: "Two run sets, call by call. Only the calls BOTH ran are compared." })
export interface CompareReport extends Schema.Schema.Type<typeof CompareReport> {}

/** A document of this format, or a `SchemaError` saying where it is not one. */
export const decode = Schema.decodeUnknownSync(CompareReport)
