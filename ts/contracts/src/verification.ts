/**
 * The **verification line** (ADR-0060 appendix §8): one named question asked
 * of a cell, a batch or a job, who answered it and how. A cell that ran holds
 * N lines, and its final status is read off them ({@link finalStatusOf}),
 * never kept apart from them.
 *
 * A line's `detail` is open: the site renders `step`, `expected`, `seen` and
 * `side` where present, and a pack may add keys of its own beside them.
 */
import * as Schema from "effect/Schema"

/** What a line answered. `pending`: a collector that has not answered yet. */
export const Answer = Schema.Literals(["pass", "fail", "not-checkable", "pending"])
export type Answer = typeof Answer.Type

/** Where a failing line points: the flow step, what was expected and seen, and whose fault it is typed to. */
export const Detail = Schema.StructWithRest(
  Schema.Struct({
    step: Schema.optionalKey(Schema.String),
    expected: Schema.optionalKey(Schema.String),
    seen: Schema.optionalKey(Schema.String),
    side: Schema.optionalKey(Schema.String)
  }),
  [Schema.Record(Schema.String, Schema.Unknown)]
)
export type Detail = typeof Detail.Type

export const Verification = Schema.Struct({
  name: Schema.String,
  /** Who answered it: the interpreter, the RFC audit, a backend double, a collector, a judge. */
  source: Schema.String,
  answer: Answer,
  message: Schema.optionalKey(Schema.String),
  detail: Schema.optionalKey(Detail),
  /** The line never decides the cell. */
  informative: Schema.optionalKey(Schema.Boolean),
  /** A failure stood down, by a known bug of the lane or by a reclassifier: it never decides the cell. */
  waived: Schema.optionalKey(Schema.Boolean),
  /**
   * A failure that is a difference the lane states its system has from the
   * reference (the lane file's `[differences]`): it never decides the cell, and
   * a cell whose deciding lines pass beside one passes with stated differences.
   */
  stated: Schema.optionalKey(Schema.Boolean)
})
export interface Verification extends Schema.Schema.Type<typeof Verification> {}

/**
 * The sources the base answers its own lines as; `rig`, the runner of a
 * scope's collectors and judges. No collector is named like one (`@sip/rig`
 * refuses it at load), so a collector's answer never stands for the base's.
 */
export const BASE_SOURCES = { interpreter: "interpreter", rfcAudit: "rfc audit", driver: "driver", rig: "rig" } as const

/** Every source of {@link BASE_SOURCES}. */
export const baseSources: ReadonlyArray<string> = Object.values(BASE_SOURCES)

/** The final status of a cell that ran, read off its lines. */
export const FinalStatus = Schema.Literals([
  "pass",
  "pass, with stated differences",
  "fail",
  "fail, still verifying",
  "ok so far",
  "unverified"
])
export type FinalStatus = typeof FinalStatus.Type

/** Whether the line takes part in the cell's final status: neither informative, waived nor stated. */
export const decides = (line: Pick<Verification, "informative" | "waived" | "stated">): boolean =>
  line.informative !== true && line.waived !== true && line.stated !== true

/** Whether the line is a failure the lane states as a difference of its system. */
export const isStated = (line: Pick<Verification, "answer" | "stated">): boolean =>
  line.stated === true && line.answer === "fail"

/**
 * The final status of a cell that ran, over the lines that decide it: a
 * `fail` fails it (still verifying while a line is `pending`), a `pending`
 * leaves it `ok so far`, a `not-checkable` leaves it `unverified`, and only
 * lines that all pass make it `pass`, `pass, with stated differences` where a
 * stated failure stands beside them. A cell no line decides was verified by
 * nothing: `unverified`, never a pass.
 */
export const finalStatusOf = (
  lines: ReadonlyArray<Pick<Verification, "answer" | "informative" | "waived" | "stated">>
): FinalStatus => {
  const deciding = lines.filter(decides)
  const has = (answer: Answer): boolean => deciding.some((line) => line.answer === answer)
  if (has("fail")) return has("pending") ? "fail, still verifying" : "fail"
  if (has("pending")) return "ok so far"
  if (has("not-checkable") || deciding.length === 0) return "unverified"
  return lines.some(isStated) ? "pass, with stated differences" : "pass"
}

/**
 * Why a cell did not run: a campaign tag, or its lane by the shape of its
 * case, left it out (`excluded`), its lane
 * lacks a need or an operation it uses (`not runnable`), no file ports it
 * (`not ported`), or it could not be driven (`error`).
 */
export const NotRun = Schema.Literals(["excluded", "not runnable", "not ported", "error"])
export type NotRun = typeof NotRun.Type

/** A cell's status: the final status of a cell that ran, or why it did not run. */
export const CellStatus = Schema.Union([FinalStatus, NotRun])
export type CellStatus = typeof CellStatus.Type

/** Every cell status, in the order the site lists them. */
export const CELL_STATUSES: ReadonlyArray<CellStatus> = [
  "pass",
  "pass, with stated differences",
  "fail",
  "fail, still verifying",
  "ok so far",
  "unverified",
  "error",
  "excluded",
  "not runnable",
  "not ported"
]

/** What a JUnit report makes of a cell: `open` while its job still verifies it. */
export type Junit = "passed" | "failure" | "error" | "skipped" | "open"

/**
 * The JUnit outcome of a cell status (appendix §8): both passes passed,
 * `fail` a failure, `unverified` and `error` errors, a cell that did not run
 * skipped, and a status a pending line leaves (`fail, still verifying`,
 * `ok so far`) open.
 */
export const junitOf = (status: CellStatus): Junit => {
  switch (status) {
    case "pass":
    case "pass, with stated differences":
      return "passed"
    case "fail":
      return "failure"
    case "fail, still verifying":
    case "ok so far":
      return "open"
    case "unverified":
    case "error":
      return "error"
    case "excluded":
    case "not runnable":
    case "not ported":
      return "skipped"
  }
}

/** The bundle file holding the lines a cell's lane answered in process. */
export const FILE = "verifications.json"

/** The lines a cell is still waiting on: `pending` ones that decide it. */
export const pending = <L extends Pick<Verification, "answer" | "informative" | "waived" | "stated">>(
  lines: ReadonlyArray<L>
): ReadonlyArray<L> => lines.filter((line) => line.answer === "pending" && decides(line))

/** The lines that fail the cell: failures that decide it. */
export const failing = <L extends Pick<Verification, "answer" | "informative" | "waived" | "stated">>(
  lines: ReadonlyArray<L>
): ReadonlyArray<L> => lines.filter((line) => line.answer === "fail" && decides(line))
