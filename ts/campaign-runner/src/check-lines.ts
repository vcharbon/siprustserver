/**
 * A campaign cell's failed checks as verification lines (`@sip/store`
 * `Verifications`), and back. Each failed check is a `fail` line of the
 * verification it belongs to ({@link nameOf}), the check kept whole in the
 * line's detail (`@sip/store` `CampaignResults.detailOf`, read back by
 * `checkOf`).
 * A cell that ran holds the lines its lane answered in process and its audit's
 * line, each failing one standing as its typed checks; where the lane answered
 * none, a `call` line in their place, failing where a check of the call failed.
 * A check its lane states as a difference of its system is a `stated` line,
 * which decides nothing, and an informative `differences` line counts them.
 *
 * The checks a pack types itself, off no lane line, are its {@link Own} list:
 * each function takes it first, after the audit's own entry.
 */
import { Verification } from "@sip/contracts"
import * as LaneDifferences from "@sip/rig/lane-differences"
import { type Check, detailOf } from "@sip/store/campaign-results"
import { type DeltaList, listOf } from "./deltas.js"

type Line = Verification.Verification

export { checkOf } from "@sip/store/campaign-results"

/** The verification the interpreter answers for the call itself. */
export const CALL = "call"

/** The audit's verification, answered off `rfc.json`. */
export const RFC_AUDIT = "rfc-audit"

/** A check a pack types itself, off no lane line: the verification it belongs to, its source, which checks it holds. */
export interface OwnCheck {
  readonly name: string
  readonly source: string
  readonly holds: (check: Check) => boolean
}

/** The checks a pack types itself, in the order they are asked; the audit's comes before them. */
export type Own = ReadonlyArray<OwnCheck>

/** The audit's own check: a gate failure anchored at `rfc`. */
const AUDIT: OwnCheck = { name: RFC_AUDIT, source: "rfc audit", holds: (check) => check.anchor === "rfc" }

/** The verdict failures a lane line states it was charged with (`detail.failures`). */
const chargedOf = (line: Line): ReadonlyArray<number> => {
  const failures = line.detail?.["failures"]
  return Array.isArray(failures) ? failures.filter((at): at is number => typeof at === "number") : []
}

/**
 * The verification `check` belongs to and its source: the lane line charged
 * with the verdict failure it states, else the audit's or the one `own`
 * types it to, else the call's.
 */
export const nameOf = (
  own: Own,
  check: Check,
  answered: ReadonlyArray<Line> = []
): { readonly name: string; readonly source: string } => {
  const failure = check.failure
  const charged = failure === undefined
    ? undefined
    : answered.find((line) => Verification.decides(line) && chargedOf(line).includes(failure))
  if (charged !== undefined) return { name: charged.name, source: charged.source }
  const typed = [AUDIT, ...own].find((one) => one.holds(check))
  return typed === undefined ? { name: CALL, source: "interpreter" } : { name: typed.name, source: typed.source }
}

/**
 * `check` as a failing line of its verification, among the lines its lane
 * `answered`; a stated one, naming its difference, where its lane states it.
 */
export const lineOf = (own: Own, check: Check, answered: ReadonlyArray<Line> = []): Line => {
  const { name, source } = nameOf(own, check, answered)
  return {
    name,
    source,
    answer: "fail",
    message: check.stated === undefined
      ? `${check.anchor} ${check.field}`
      : `${check.anchor} ${check.field} (stated: ${check.stated.difference})`,
    detail: detailOf(check),
    ...(check.stated === undefined ? {} : { stated: true })
  }
}

/** The rig's informative line counting a cell's stated differences. */
export const DIFFERENCES = "differences"

/** The header a check names, canonical; none for a check of another field. */
const headerOf = (check: Check): ReadonlyArray<string> => {
  const match = /^header\(([^()]+)\)/.exec(check.field)
  return match === null ? [] : [LaneDifferences.canonicalHeader(match[1]!)]
}

/** `n` differences on `headers` headers, as a line counts them; the headers left out where none of them is a header's. */
const countOf = (n: number, headers: number): string => (headers === 0 ? `${n}` : `${n} on ${headers} header(s)`)

/**
 * The informative line counting `checks`' stated differences: how many, on how
 * many headers, then each difference by name with its own counts and reason,
 * and the lane list `list` where one of them is a delta rule it accepts; none
 * where no check is stated. The header names stay in the lines it counts.
 */
export const differencesLineOf = (checks: ReadonlyArray<Check>, list?: DeltaList): Line | undefined => {
  const stated = checks.filter((check) => check.stated !== undefined)
  if (stated.length === 0) return undefined
  const byName = new Map<string, { readonly reason: string; readonly checks: Array<Check> }>()
  for (const check of stated) {
    const named = byName.get(check.stated!.difference) ?? { reason: check.stated!.reason, checks: [] }
    named.checks.push(check)
    byName.set(check.stated!.difference, named)
  }
  const headers = (some: ReadonlyArray<Check>): number => new Set(some.flatMap(headerOf)).size
  const each = [...byName].map(([name, named]) => `${name} ${countOf(named.checks.length, headers(named.checks))}: ${named.reason}`)
  const all = headers(stated)
  return {
    name: DIFFERENCES,
    source: Verification.BASE_SOURCES.rig,
    answer: "pass",
    message: `${stated.length} stated difference(s)${all === 0 ? "" : ` on ${all} header(s)`}: ${each.join("; ")}` +
      (list === undefined ? "" : `; by the lane list ${listOf(list)}`),
    detail: { differences: stated.length, headers: all, ...(list === undefined ? {} : { list: list.file, pack: list.pack }) },
    informative: true
  }
}

/**
 * A deciding `line` whose typed checks are all stated: a pass where it fails
 * charged with stated failures alone (`statedAt`, their verdict indices), its
 * message saying so; else the line as its lane answered it.
 */
const passingOf = (line: Line, statedAt: ReadonlySet<number>): Line => {
  const charged = chargedOf(line)
  if (line.answer !== "fail" || charged.length === 0 || !charged.every((at) => statedAt.has(at))) return line
  return { name: line.name, source: line.source, answer: "pass", message: `${charged.length} failure(s), each stated` }
}

/**
 * The lines of a cell that ran with `checks` failed: the lines its lane
 * `answered` (else a `call` line, failing where a check of the call failed),
 * then its `audit` line where it states one; each that decides the cell
 * standing as the failed checks that belong to it (its source kept) where
 * there are any, and the checks no such line names following; a stated
 * check's line is a stated one, and the line counting them all closes the
 * list ({@link differencesLineOf}). A deciding line whose checks are all
 * stated stays, before them: passing where its lane charged it with them
 * alone, a lane's synthetic `call` line passing where they are its only ones.
 * The counting line names the lane list `list` where it stated one of them.
 */
export const linesOf = (
  own: Own,
  checks: ReadonlyArray<Check>,
  answered?: ReadonlyArray<Line>,
  audit?: Line,
  list?: DeltaList
): ReadonlyArray<Line> => {
  const failed = checks.map((check) => lineOf(own, check, answered))
  const lane = answered ?? [{
    name: CALL,
    source: "interpreter",
    answer: failed.some((line) => line.name === CALL && line.stated !== true) ? "fail" : "pass"
  } satisfies Line]
  const stated = audit === undefined ? lane : [...lane, audit]
  const deciding = stated.filter(Verification.decides)
  const statedAt = new Set(checks.flatMap((check) => (check.stated === undefined || check.failure === undefined ? [] : [check.failure])))
  const kept = stated.flatMap((line): ReadonlyArray<Line> => {
    const typed = Verification.decides(line) ? failed.filter((check) => check.name === line.name) : []
    const own = typed.map((check) => ({ ...check, source: line.source }))
    if (typed.length === 0 || typed.some((check) => check.stated !== true)) return typed.length === 0 ? [line] : own
    return [passingOf(line, statedAt), ...own]
  })
  const counted = differencesLineOf(checks, list)
  return [
    ...kept,
    ...failed.filter((check) => !deciding.some((line) => line.name === check.name)),
    ...(counted === undefined ? [] : [counted])
  ]
}

/**
 * The audit's line of a cell off its `rfc.json`: a pass where it audited the
 * cell and nothing gates, a failure counting the gating findings (each typed
 * as its check), not checkable where it states the cell not audited; none
 * where the cell wrote no `rfc.json`.
 */
export const auditLineOf = (
  rfc: { readonly status: string; readonly reason?: string | undefined; readonly gating: number } | undefined
): Line | undefined => {
  if (rfc === undefined) return undefined
  const line = { name: RFC_AUDIT, source: AUDIT.source }
  if (rfc.status !== "audited") {
    return { ...line, answer: "not-checkable", message: `not audited: ${rfc.reason ?? "no reason stated"}` }
  }
  return rfc.gating === 0 ? { ...line, answer: "pass" } : { ...line, answer: "fail", message: `${rfc.gating} charge(s)` }
}

