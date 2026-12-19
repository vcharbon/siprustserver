/**
 * Which failures of a cell's `verdict.json` are differences its lane states
 * its system has from the reference (`@sip/rig` `LaneDifferences`). Only a
 * header check that did not hold can be one: a `check-failed` whose field is
 * `header(<Name>)` (or one item of it), its op `eq` (the value) or `exists`
 * (the presence). Every other failure (a start line, the sequence of the
 * messages, a body, a dialled user, a timer) is always judged.
 *
 * - On a header the lane does not judge, any such failure is of the class
 *   the lane's `classes` hold the header in, else of `unjudged-header`.
 * - On a judged header, an `eq` failure is a named difference where the
 *   system's list holds every token the step's failing rows of the header
 *   state and, beside them, only tokens the difference `adds`, at least one.
 *   The rows a step states that held are no failure, so a row whose tokens
 *   the list lacks always fails; a token neither the rows nor `adds` name
 *   fails the check.
 */
import * as LaneDifferences from "@sip/rig/lane-differences"
import type { StatedDifference } from "@sip/store/campaign-results"

/** One failure the lane states: the difference's name (the class, or the named difference) and its reason. */
export type Stated = StatedDifference

type Failure = Readonly<Record<string, unknown>>

/** The header a failure checks, canonical, and whether it checks the header whole; undefined for a failure of any other field. */
const headerOf = (failure: Failure): { readonly header: string; readonly whole: boolean } | undefined => {
  if (failure["failure"] !== "check-failed" || (failure["op"] !== "eq" && failure["op"] !== "exists")) return undefined
  const field = failure["field"]
  const match = typeof field === "string" ? /^header\(([^()]+)\)(\[\d+\])?$/.exec(field) : null
  return match === null ? undefined : { header: LaneDifferences.canonicalHeader(match[1]!), whole: match[2] === undefined }
}

/** The comma-separated items of a header's value, trimmed, empty ones dropped. */
const tokensOf = (value: unknown): ReadonlyArray<string> =>
  typeof value === "string" ? value.split(",").map((item) => item.trim()).filter((item) => item !== "") : []

/**
 * Whether the `eq` failures `group`, one step's failing rows of one header,
 * are what `named` states: the system's list holds every token they state
 * and, beside them, only tokens `named` adds, at least one.
 */
const addsOnly = (named: LaneDifferences.Named, group: ReadonlyArray<Failure>): boolean => {
  const expected = new Set(group.flatMap((failure) => tokensOf(failure["expected"])))
  return group.every((failure) => {
    const observed = new Set(tokensOf(failure["observed"]))
    const extra = [...observed].filter((token) => !expected.has(token))
    return [...expected].every((token) => observed.has(token)) && extra.length > 0 &&
      extra.every((token) => named.adds.includes(token))
  })
}

/** The failures of `failures` that `differences` states, by their index in the verdict. */
export const statedOf = (
  differences: LaneDifferences.Differences,
  failures: ReadonlyArray<Failure>
): ReadonlyMap<number, Stated> => {
  const stated = new Map<number, Stated>()
  for (const [at, failure] of failures.entries()) {
    const checked = headerOf(failure)
    if (checked === undefined) continue
    if (differences.judged !== undefined && !differences.judged.has(checked.header)) {
      stated.set(at, LaneDifferences.unjudgedOf(differences, checked.header))
      continue
    }
    if (!checked.whole || failure["op"] !== "eq") continue
    const group = failures.filter((other) => {
      const of = headerOf(other)
      return of !== undefined && of.whole && other["op"] === "eq" && of.header === checked.header && other["site"] === failure["site"]
    })
    const named = differences.named.find((one) => one.header === checked.header && addsOnly(one, group))
    if (named !== undefined) stated.set(at, { difference: named.name, reason: named.reason })
  }
  return stated
}
