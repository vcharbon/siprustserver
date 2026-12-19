/**
 * What one cell came to on a lane, from the replay tool's exit code and the
 * bundle it wrote: `error` when no call was judged (refused, environment,
 * panicked: exit 2–4), `failure` when the verdict failed (a check, or a
 * gate it charges, the cleanup among them) or the RFC audit gated, else
 * `pass`. A verdict failure the lane states as a difference of its system
 * fails nothing: it is a stated check (`stated.ts`), and so is one a delta
 * rule the lane's list accepts names (`deltas.ts`). The message names each
 * failed check on a line of its own, read off `verdict.json` and `rfc.json`,
 * a pass with stated checks counts them; an error's is the tool's own summary. A
 * failure's checks are typed by the pack's {@link Typer} off the bundle and
 * the compiled case; the lines the lane answered in process off
 * `verifications.json` where the cell wrote it, and the audit's line off
 * `rfc.json` (`check-lines.ts` `auditLineOf`). A hosted-lane cell
 * whose batch's end did not run ({@link unjudgedAtEnd}) is an error whatever
 * its verdict says. An error that wrote no bundle (a cell not run) states
 * none, so no collector reads one. What a pack's collectors answer of a cell is joined by
 * the batch (`replay.ts`). A cell claiming
 * of a collector no part of the lane answers is skipped where it would pass,
 * naming the claims not requested (`claims.ts`).
 */
import { Verification } from "@sip/contracts"
import * as LaneDifferences from "@sip/rig/lane-differences"
import { answeredOf, VERIFICATIONS_FILE } from "@sip/store/cell-lines"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Schema from "effect/Schema"
import * as path from "node:path"
import { type Cell, type CellResult, errored, type Lane, skippedOf } from "./cell.js"
import * as CheckLines from "./check-lines.js"
import { notRequestedOf } from "./claims.js"
import { classifiedOf, type Deltas, deltaStatedOf, unacceptedLineOf } from "./deltas.js"
import { type Stated, statedOf } from "./stated.js"
import type { Check } from "@sip/store/campaign-results"

const Verdict = Schema.Struct({
  status: Schema.String,
  failed_step: Schema.optionalKey(Schema.NullOr(Schema.String)),
  failures: Schema.optionalKey(Schema.Array(Schema.Record(Schema.String, Schema.Unknown)))
})

const Finding = Schema.Struct({ rule: Schema.String, detail: Schema.String, gating: Schema.Boolean })

/** What a failed cell's typer reads: the verdict's failures, the RFC audit's findings, the cell's bundle and the cell. */
export interface Failed {
  /** `verdict.json`'s `failures`. */
  readonly failures: ReadonlyArray<Readonly<Record<string, unknown>>>
  /** `rfc.json`'s `findings`. */
  readonly rfc: ReadonlyArray<{ readonly rule: string; readonly detail: string; readonly gating: boolean }>
  /** The cell's bundle directory. */
  readonly bundle: string
  readonly cell: Cell
}

/**
 * The pack's typer of a failed cell's checks: one check per failure of the
 * verdict and per gating RFC finding (and any the pack adds), each anchored
 * and typed to a side off what the bundle and the compiled case hold.
 */
export type Typer = (failed: Failed) => Effect.Effect<ReadonlyArray<Check>, never, FileSystem.FileSystem>

const Rfc = Schema.Struct({
  status: Schema.String,
  reason: Schema.optionalKey(Schema.String),
  findings: Schema.optionalKey(Schema.Array(Finding))
})

/** One failure of `verdict.json` on one line: its kind, then its fields. */
export const failureLine = (failure: Readonly<Record<string, unknown>>): string => {
  const { failure: kind, ...rest } = failure
  if (kind === "check-failed") {
    return `${rest.site}: ${rest.field} ${rest.op} ${JSON.stringify(rest.expected)}, observed ${JSON.stringify(rest.observed)}`
  }
  const fields = Object.entries(rest).map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`)
  return `${String(kind)}: ${fields.join(" ")}`
}

/** The JSON at `file` decoded by `schema`, none where it does not read or decode. */
export const readJson = <S extends Schema.Top>(file: string, schema: S) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    const text = yield* fs.readFileString(file)
    return yield* Schema.decodeUnknownEffect(Schema.fromJsonString(schema))(text)
  }).pipe(Effect.option)

/** The JSON at `file`, or `fallback` where it does not read. */
export const readAny = (file: string, fallback: unknown) =>
  readJson(file, Schema.Unknown).pipe(Effect.map((read) => (read._tag === "Some" ? read.value : fallback)))

/** The verdict failures a lane line states it was charged with (`detail.failures`). */
const chargedOf = (line: Verification.Verification): ReadonlyArray<number> => {
  const failures = line.detail?.["failures"]
  return Array.isArray(failures) ? failures.filter((at): at is number => typeof at === "number") : []
}

/**
 * Whether a line the lane answered fails the cell beyond the failures its
 * lane states: a deciding failure charged with none, or with one `stated`
 * does not hold.
 */
const failsBeyond = (line: Verification.Verification, stated: ReadonlyMap<number, Stated>): boolean => {
  if (line.answer !== "fail" || !Verification.decides(line)) return false
  const charged = chargedOf(line)
  return charged.length === 0 || charged.some((at) => !stated.has(at))
}

/** `checks` with each one a verdict failure `stated` holds marked as that difference. */
const markedOf = (checks: ReadonlyArray<Check>, stated: ReadonlyMap<number, Stated>): ReadonlyArray<Check> =>
  checks.map((check) => {
    const difference = check.failure === undefined ? undefined : stated.get(check.failure)
    return difference === undefined ? check : { ...check, stated: difference }
  })

/**
 * The cell's result on `lane` from the tool's `exit` code, its `summary` line
 * and its `bundle`, its checks typed by `typer`, each verdict failure the
 * lane's `differences` state marked as a difference, never a failure
 * (`stated.ts`). Where the lane classifies (`deltas`), the cell's shape probes
 * are classified, and each failure the table leaves whose probes at its place
 * the lane's list all accepts is stated as their rule (`deltas.ts`), the
 * counting line naming the list; a probe the list does not accept decides
 * nothing and shows on an informative line. A cell whose every verdict
 * failure is stated passes, its stated checks kept, where nothing else fails
 * it: its `rfc.json` read with no gating finding, a `call` line among the
 * lines its lane answered (`verifications.json`), and every failing one of
 * them charged with stated failures alone. Each line of a check the lane
 * does not make (`notChecked`) reads `not-checked` for its reason, deciding
 * nothing, the result holding them for its lines to come.
 */
export const judge = <C extends Cell>(
  typer: Typer,
  lane: Lane,
  cell: C,
  exit: number,
  summary: string,
  bundle: string,
  differences: LaneDifferences.Differences = LaneDifferences.NONE,
  deltas?: Deltas,
  notChecked: Verification.NotChecked = Verification.CHECKS_ALL
) =>
  Effect.gen(function*() {
    const base = { ...errored(lane, cell, ""), bundle }
    if (exit >= 2) {
      const wrote = yield* Effect.flatMap(FileSystem.FileSystem, (fs) => fs.exists(bundle)).pipe(Effect.orElseSucceed(() => true))
      const own = wrote ? base : errored(lane, cell, "")
      return { ...own, message: summary.trim() } satisfies CellResult<C>
    }
    const verdict = yield* readJson(path.join(bundle, "verdict.json"), Verdict)
    const rfc = yield* readJson(path.join(bundle, "rfc.json"), Rfc)
    if (verdict._tag === "None") {
      return { ...base, message: `no verdict.json in ${bundle}: ${summary.trim()}` } satisfies CellResult<C>
    }
    const failures = verdict.value.failures ?? []
    const findings = rfc._tag === "Some" ? rfc.value.findings ?? [] : []
    const tabled = statedOf(differences, failures)
    const classified = deltas === undefined ? undefined : yield* classifiedOf(deltas, bundle)
    const byRule = deltas === undefined || classified === undefined
      ? new Map<number, Stated>()
      : deltaStatedOf(deltas, failures, classified, new Set(tabled.keys()))
    const stated: ReadonlyMap<number, Stated> = new Map([...tabled, ...byRule])
    const unaccepted = deltas === undefined || classified === undefined ? undefined : unacceptedLineOf(classified, deltas.list)
    const deltaList = byRule.size === 0 ? undefined : deltas?.list
    const read = answeredOf(yield* readAny(path.join(bundle, VERIFICATIONS_FILE), null))
    const answered = read === null ? null : Verification.notCheckedOf(read, notChecked)
    const lines = failures.flatMap((failure, at) => (stated.has(at) ? [] : [failureLine(failure)]))
    for (const f of findings) if (f.gating) lines.push(`rfc ${f.rule}: ${f.detail}`)
    const explained = stated.size > 0 && stated.size === failures.length && rfc._tag === "Some" &&
      (answered ?? []).some((line) => line.name === CheckLines.CALL)
    const failed = lines.length > 0 ||
      (answered ?? []).some((line) => failsBeyond(line, stated)) ||
      (!explained && (verdict.value.status === "failed" || exit === 1))
    if (failed && lines.length === 0) lines.push(summary.trim())
    const typed = failed || stated.size > 0 ? markedOf(yield* typer({ failures, rfc: findings, bundle, cell }), stated) : []
    const checks = failed ? typed : typed.filter((check) => check.stated !== undefined)
    const counted = CheckLines.differencesLineOf(checks, deltaList)
    const audit = CheckLines.auditLineOf(
      rfc._tag === "Some"
        ? { status: rfc.value.status, reason: rfc.value.reason, gating: findings.filter((f) => f.gating).length }
        : undefined
    )
    const result = {
      ...base,
      ...(answered === null ? {} : { answered }),
      ...(notChecked.size === 0 ? {} : { notChecked }),
      ...(audit === undefined ? {} : { audit }),
      ...(deltaList === undefined ? {} : { deltaList }),
      ...(unaccepted === undefined ? {} : { deltas: unaccepted }),
      verdict: verdict.value.status,
      failedStep: verdict.value.failed_step ?? null,
      rfcGating: rfc._tag === "Some" ? findings.filter((f) => f.gating).length : null,
      checks,
      status: failed ? "failure" : "pass",
      message: failed ? lines.join("\n") : counted?.message ?? ""
    } satisfies CellResult<C>
    const notRequested = failed ? undefined : notRequestedOf(lane, cell)
    return notRequested === undefined ? result : skippedOf(result, notRequested)
  })

/**
 * `result` of a cell whose batch never wrote its end line (its bound, its
 * death): the gates and checks the batch's end runs never judged its calls,
 * so a judged cell is an error naming why; one already an error keeps its own.
 */
export const unjudgedAtEnd = <C extends Cell>(result: CellResult<C>, why: string): CellResult<C> =>
  result.status === "error"
    ? result
    : { ...result, status: "error", message: `not judged: the batch's end did not run: ${why}`, checks: [] }
