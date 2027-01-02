/**
 * The main error of one cell: which of everything a failing cell wrote a
 * reader leads with. Pure — the bundle reader hands it what it read, and this
 * decides nothing about disk or SQL.
 *
 * The precedence is the one {@link MainErrorKind} states. Two gates move it:
 * where the body gate is what refused the cell (every verdict failure a named
 * rule accepts), the body row leads right after the refusal and the charges,
 * then the header gate's rows; and a verdict failure a lane rule answered (a
 * passing shape record at its step) never leads over a record no rule accepts.
 * A failing cell with nothing to read is said to have none rather than left
 * blank, so a row never shows a failure with no name.
 */
import * as Schema from "effect/Schema"
import * as Bundle from "./bundle/index.js"
import * as Records from "./confrontation.js"
import * as HeaderFailure from "./header-failure.js"

export const MainErrorKind = Schema.Literals(["rfc", "died", "failure", "bad-body", "refused"]).annotate({
  description: "Which evidence the cell leads with, the first of these it has. `refused`: the run was refused or " +
    "crashed before a verdict. `rfc`: an RFC violation charged to the system. `died`: the first " +
    "`unmatched-datagram` or `expect-timed-out`. `failure`: the verdict's first other failure, else the " +
    "first header or shape difference no rule accepts. `bad-body`: a body difference no rule accepts."
})
export type MainErrorKind = typeof MainErrorKind.Type

export const SourceFault = Schema.Struct({
  rule: Schema.String.annotate({ description: "The RFC rule's id." }),
  rfc: Schema.NullOr(Schema.String).annotate({ description: "The section it cites." }),
  detail: Schema.String.annotate({ description: "The party, then what it did." })
}).annotate({
  description: "An RFC violation of a SCRIPTED party the document does not state, on its earliest message: the " +
    "party repeats a captured message where, in this run, the RFC does not allow it. Never the " +
    "system's, and it fails no cell."
})
export interface SourceFault extends Schema.Schema.Type<typeof SourceFault> {}

export const MainError = Schema.Struct({
  kind: MainErrorKind,
  rule: Schema.NullOr(Schema.String).annotate({
    description: "The name to count by: an RFC rule's id, a failure's tag, a record's class, `bad-body`, " +
      "`interpreter-refused`, or, where a header failed, the header, what happened to it and its " +
      "message."
  }),
  rfc: Schema.NullOr(Schema.String).annotate({
    description: "The section an RFC rule cites, `RFC 3581 §4`; null where the detail cites none."
  }),
  step: Schema.NullOr(Schema.String).annotate({ description: "The flow step it happened at; null where it has none." }),
  expected: Schema.NullOr(Schema.String).annotate({ description: "On `died`: the message the step waited for." }),
  detail: Schema.String.annotate({
    description: "The evidence on one line: the finding's text, why the step refused what came, every header that " +
      "failed, or a record's naming rule and signature."
  }),
  source: Schema.optionalKey(SourceFault.annotate({
    description: "A scripted party's own violation in the same run; absent where it has none."
  })),
  headers: Schema.optionalKey(Schema.Array(Schema.String).annotate({
    description: "Every header `detail` lists, each once under its full name; absent where no header failed."
  }))
}).annotate({
  description: "The ONE thing a failing cell is said to have failed on. It is a label to sort and count by, not " +
    "the cause: the verdict, the audit and the records hold the rest."
})
export interface MainError extends Schema.Schema.Type<typeof MainError> {}

export interface Input {
  readonly passed: boolean
  readonly skipped: string | null
  /** The campaign cell's own `error`, set where the cell crashed or was refused. */
  readonly error?: string | undefined
  readonly verdict?: Bundle.RunVerdict | null | undefined
  /** The gating findings that STAND against the SUT after the inheritance ruling. */
  readonly charged: ReadonlyArray<Bundle.RfcFinding>
  /** The audit's source faults: scripted parties' violations the document does not state. */
  readonly source?: ReadonlyArray<Bundle.RfcFinding> | undefined
  /** The cell's confrontation classification counts, where it wrote one. */
  readonly confrontation?: Confrontation | undefined
  /** The cell's confrontation records, where it wrote them: what answers a failure, and what no rule accepts. */
  readonly records?: ReadonlyArray<Records.ConfrontationRecord> | undefined
  /** The body rows no rule accepts, earliest step first ({@link failingBody}). */
  readonly body?: ReadonlyArray<Records.ConfrontationRecord> | undefined
  /** The body gate refused the cell: without its rows, the bless would have held (`rule-hits.json`). */
  readonly bodyGated?: boolean | undefined
  /** The header gate refused the cell: without its header rows no rule accepts, it would have passed (`rule-hits.json`). */
  readonly headerGated?: boolean | undefined
}

/** The two confrontation classes that refuse a cell whose verdict is clean. */
export interface Confrontation {
  readonly unknown: number
  readonly unlisted: number
}

/** The tag a cell the interpreter refused or crashed on carries as its rule. */
export const INTERPRETER_REFUSED = "interpreter-refused"

/** The tag a body delta carries as its rule and its kind. */
export const BAD_BODY = "bad-body"

/** The gate a header row no rule or declaration accepts fails a cell under (`rule-hits.json`). */
export const BAD_HEADER = "bad-header"

/**
 * The body rows no lane rule answers for, in record order: every `body:` row,
 * the session description's `body:sdp:` rows included, whatever its media type.
 */
export const failingBody = (
  records: ReadonlyArray<Records.ConfrontationRecord>
): ReadonlyArray<Records.ConfrontationRecord> => records.filter((r) => r.kind === "body" && !Records.recordPasses(r))

/** `RFC 3261`, or `RFC 3261 §17.2.1`; a sentence's full stop is not part of the section. */
const CITATION = /RFC \d+(?: §\d+(?:\.\d+)*)?/

/** The first RFC a finding's detail cites, section included; null where it cites none. */
export const citation = (detail: string): string | null => CITATION.exec(detail)?.[0] ?? null

/** A gate as the run spells it: the method, `<status> to <method>`, or the bare status. */
export const gatedOnText = (gatedOn: Bundle.GatedOn | string): string => {
  if (typeof gatedOn === "string") return gatedOn
  if (gatedOn.kind === "request") return gatedOn.method
  return gatedOn.cseq_method === undefined ? String(gatedOn.status) : `${gatedOn.status} to ${gatedOn.cseq_method}`
}

const firstLine = (text: string): string => text.split("\n")[0] ?? text

const none = (kind: MainError["kind"]): MainError => ({
  kind,
  rule: null,
  rfc: null,
  step: null,
  expected: null,
  detail: ""
})

const isDeath = (failure: Bundle.Failure): failure is Extract<
  Bundle.Failure,
  { failure: "unmatched-datagram" | "expect-timed-out" }
> => failure.failure === "unmatched-datagram" || failure.failure === "expect-timed-out"

/** The earliest-offending charge; an unplaced one sorts after every placed one. */
const leading = (charged: ReadonlyArray<Bundle.RfcFinding>): Bundle.RfcFinding | undefined =>
  [...charged].sort((a, b) =>
    (a.offending ?? Number.MAX_SAFE_INTEGER) - (b.offending ?? Number.MAX_SAFE_INTEGER)
  )[0]

/** A failure's fields on one line: its `detail` or `reason` where it has one, else every field it carries. */
const render = (failure: Bundle.Failure): string => {
  const fields = failure as unknown as Record<string, unknown>
  for (const key of ["detail", "reason"]) {
    if (typeof fields[key] === "string") return firstLine(fields[key] as string)
  }
  return Object.entries(fields)
    .filter(([key]) => key !== "failure")
    .map(([key, value]) => `${key}=${typeof value === "string" ? value : JSON.stringify(value)}`)
    .join(" ")
    .replace(/\n/g, " ")
}

/**
 * A death names its step; the gate and the reason are read only where the
 * verdict states them, because a verdict the contract could not decode is
 * still a death at a step (`bundle.ts`).
 */
const died = (failure: Extract<Bundle.Failure, { failure: "unmatched-datagram" | "expect-timed-out" }>): MainError => {
  const gate = failure.gated_on as Bundle.GatedOn | string | undefined
  const detail = failure.failure === "unmatched-datagram"
    ? (typeof failure.reason === "string" ? firstLine(failure.reason) : "")
    : (typeof failure.within_ms === "number" ? `nothing matched within ${failure.within_ms} ms` : "")
  return {
    ...none("died"),
    step: failure.step,
    expected: gate === undefined ? null : gatedOnText(gate),
    detail
  }
}

/** A side's values as lines: a whole-document value is split on its line endings, blank lines dropped. */
const linesOf = (values: ReadonlyArray<string>): ReadonlyArray<string> =>
  values.flatMap((value) => value.split(/\r?\n/)).filter((line) => line !== "")

const ending = (text: string): string => (text.includes("\r\n") ? "CRLF" : text.includes("\n") ? "LF" : "none")

/** What two texts with the same lines differ by: their line endings, their blank lines, or other bytes. */
const bytesDelta = (captured: string, replayed: string): string => {
  const a = ending(captured)
  const b = ending(replayed)
  if (a !== b) return `line endings differ (${a} → ${b})`
  const blanks = (text: string): number => text.split(/\r?\n/).filter((line) => line === "").length
  if (blanks(captured) !== blanks(replayed)) return "blank lines differ"
  return "bytes differ"
}

/**
 * A body row: its step, and its signature with the first line where the two
 * sides differ, `(none)` for a side that ran out of lines first; where every
 * line is the same, what the bytes differ by. The rule naming the row leads,
 * where one names it.
 */
const badBody = (row: Records.ConfrontationRecord): MainError => {
  const captured = linesOf(row.captured)
  const replayed = linesOf(row.replayed)
  let at = 0
  while (at < captured.length && at < replayed.length && captured[at] === replayed[at]) at++
  const said = captured[at] === undefined && replayed[at] === undefined
    ? bytesDelta(row.captured.join(""), row.replayed.join(""))
    : `${captured[at] ?? "(none)"} → ${replayed[at] ?? "(none)"}`
  return {
    ...none(BAD_BODY),
    rule: BAD_BODY,
    step: row.step === "" ? null : row.step,
    detail: `${row.rule === "" ? "" : `${row.rule}: `}${row.signature}: ${said}`
  }
}

/**
 * The body row a cell leads with: the earliest a rule names — it states its
 * cause — else the earliest; `rows` is earliest first.
 */
export const leadingBody = (
  rows: ReadonlyArray<Records.ConfrontationRecord>
): Records.ConfrontationRecord | undefined => rows.find((row) => row.rule !== "") ?? rows[0]

/** The leading source fault of `findings`, as a main error states it; undefined where there is none. */
export const sourceFaultOf = (findings: ReadonlyArray<Bundle.RfcFinding>): SourceFault | undefined => {
  const fault = leading(findings)
  return fault === undefined
    ? undefined
    : { rule: fault.rule, rfc: citation(fault.detail), detail: `${fault.actor ?? "a scripted party"}: ${fault.detail}` }
}

/** What one cell failed on, or null where it did not fail. */
export const mainErrorOf = (input: Input): MainError | null => {
  if (input.skipped !== null || input.passed) return null
  if (input.error !== undefined) {
    return { ...none("refused"), rule: INTERPRETER_REFUSED, detail: firstLine(input.error) }
  }
  const source = sourceFaultOf(input.source ?? [])
  const error = sutErrorOf(input)
  return source === undefined ? error : { ...error, source }
}

/**
 * The step a passing shape record answers a failure at: a refused datagram, an
 * absence or an omitted 100 at the failure's own step, a stray at none;
 * undefined for a failure no record answers.
 */
const answerStep = (failure: Bundle.Failure): string | undefined => {
  if (
    failure.failure === "unmatched-datagram" ||
    failure.failure === "expect-timed-out" ||
    failure.failure === "trying-omitted"
  ) {
    return failure.step
  }
  if (failure.failure === "unexpected-datagram" || failure.failure === "datagram-after-flow") return ""
  return undefined
}

/** The signature prefix of the record that states an omitted 100, the one record that answers it. */
const OMITTED_RECORD = "shape:trying-omitted:"

/**
 * Whether a passing shape record answers `failure` at its step: a difference a
 * lane rule accepted. An omitted 100 is answered by its own omission record
 * alone, as the bless reads it.
 */
const answered = (failure: Bundle.Failure, records: ReadonlyArray<Records.ConfrontationRecord>): boolean => {
  const at = answerStep(failure)
  const states = (r: Records.ConfrontationRecord): boolean =>
    failure.failure !== "trying-omitted" || r.signature.startsWith(OMITTED_RECORD)
  return at !== undefined &&
    records.some((r) => r.kind === "shape" && r.step === at && Records.recordPasses(r) && states(r))
}

/** The distinct canonical headers `failures` name ({@link HeaderFailure.headerOf}), in their order. */
const headersOf = (failures: ReadonlyArray<HeaderFailure.HeaderFailure>): ReadonlyArray<string> => [
  ...new Set(failures.map(HeaderFailure.headerOf))
]

/**
 * The header rows no rule or declaration accepts, `rows` in record order: the
 * leading row's {@link HeaderFailure.text} its `rule`, its step, every row's
 * {@link HeaderFailure.entryOfRecord} once its `detail`, their headers named;
 * undefined where no row states a header failure.
 */
const headerRowsError = (rows: ReadonlyArray<Records.ConfrontationRecord>): MainError | undefined => {
  const stated = rows.flatMap((row) => {
    const failure = HeaderFailure.ofRecord(row)
    const entry = HeaderFailure.entryOfRecord(row)
    return failure === undefined || entry === undefined ? [] : [{ row, failure, entry }]
  })
  const [first] = stated
  if (first === undefined) return undefined
  return {
    ...none("failure"),
    rule: HeaderFailure.text(first.failure),
    step: first.row.step === "" ? null : first.row.step,
    detail: [...new Set(stated.map((one) => one.entry))].join(HeaderFailure.SEPARATOR),
    headers: headersOf(stated.map((one) => one.failure))
  }
}

/**
 * A non-body record no rule accepts: a header row in the header form
 * ({@link headerRowsError}), any other its class, its step, the rule naming it
 * and its signature.
 */
const refusingRecord = (record: Records.ConfrontationRecord): MainError =>
  headerRowsError([record]) ?? {
    ...none("failure"),
    rule: record.class,
    step: record.step === "" ? null : record.step,
    detail: `${record.rule === "" ? "" : `${record.rule}: `}${record.signature}`
  }

/**
 * A cell whose leading failure is the header check at `site`: `rule` its
 * {@link HeaderFailure.text}, `step` its step, `detail` the
 * {@link HeaderFailure.entryOf} of every header failure of `failures` in
 * order, each once, their headers named.
 */
const headerError = (
  leading: HeaderFailure.HeaderFailure,
  site: string,
  failures: ReadonlyArray<Bundle.Failure>,
  records: ReadonlyArray<Records.ConfrontationRecord>
): MainError => ({
  ...none("failure"),
  rule: HeaderFailure.text(leading),
  step: HeaderFailure.stepOfSite(site),
  detail: [...new Set(failures.flatMap((failure) => HeaderFailure.entryOf(failure, records) ?? []))]
    .join(HeaderFailure.SEPARATOR),
  headers: headersOf(failures.flatMap((failure) => HeaderFailure.of(failure, records) ?? []))
})

/** The SUT's side of a failing cell: what it failed on, the source fault aside. */
const sutErrorOf = (input: Input): MainError => {
  const charge = leading(input.charged)
  if (charge !== undefined) {
    return { ...none("rfc"), rule: charge.rule, rfc: citation(charge.detail), detail: charge.detail }
  }
  const body = leadingBody(input.body ?? [])
  if (input.bodyGated === true && body !== undefined) return badBody(body)
  const records = input.records ?? []
  const gatedHeaders = input.headerGated === true ? headerRowsError(Records.failingHeaders(records)) : undefined
  if (gatedHeaders !== undefined) return gatedHeaders
  const verdict = input.verdict ?? undefined
  if (verdict === undefined) {
    return { ...none("failure"), rule: "no-verdict", detail: "the cell wrote no verdict" }
  }
  const refusing = records.find((r) => r.kind !== "body" && !Records.recordPasses(r))
  const all = verdict.failures ?? []
  const open = all.filter((failure) => !answered(failure, records))
  // An answered failure leads only where nothing else can be named.
  const failures = open.length > 0 ? open : refusing === undefined && body === undefined ? all : []
  const death = failures.find(isDeath)
  if (death !== undefined) return died(death)
  const first = failures[0]
  if (first === undefined && refusing !== undefined) return refusingRecord(refusing)
  if (first === undefined && body !== undefined) return badBody(body)
  const header = first === undefined ? undefined : HeaderFailure.of(first, records)
  if (first?.failure === "check-failed" && header !== undefined) return headerError(header, first.site, failures, records)
  // A clean verdict the reclassifier still refused: the confrontation records
  // are what refused it, so the detail names them.
  if (first === undefined) {
    const counts = input.confrontation
    return {
      ...none("failure"),
      rule: "reclassified",
      detail: counts === undefined
        ? `verdict ${verdict.status} with no failure named and no classification`
        : `confrontation: ${counts.unknown} unknown, ${counts.unlisted} unlisted`
    }
  }
  return {
    ...none("failure"),
    rule: first.failure,
    step: Bundle.failureStep(first) ?? null,
    detail: render(first)
  }
}
