/**
 * Why a case of a run did not pass, in one wording whatever the lane: each
 * reason names the message it is about by its leg (`A final`, `B1 INVITE`,
 * `@sip/campaign-runner` `anchors.ts`), never a step by its number.
 */
import { anchorOf } from "@sip/campaign-runner/anchors"
import { type CellResult, failedChecksOf } from "@sip/campaign-runner/cell"
import { Verification } from "@sip/contracts"
import { titleOf } from "@sip/corpus/report/recorded-call"
import { ranUnchecked } from "@sip/store/campaign-results"
import type { Failure } from "./run-surface.ts"

type Json = Readonly<Record<string, unknown>>

/** What the reasons of a case are read from beside its result. */
export interface Read {
  /** The document it ran, for the message of each step. */
  readonly document: unknown
  /** Its bundle's verdict. */
  readonly verdict: unknown
  /** The bound of its waits, in seconds; undefined where the run put none. */
  readonly within: number | undefined
  /** Why nothing on its lane answers a claim of this name. */
  readonly unanswered: (claim: string) => string
}

/** What the reasons are read of a result. */
export type Reasoned = Pick<CellResult, "status" | "message" | "checks" | "answered" | "collected" | "skipped"> & { readonly cell: Pick<CellResult["cell"], "notRequested"> }

const object = (value: unknown): Json => (typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {})

const reason = (check: string, expected: string | null | undefined, seen: string | null | undefined): Failure => ({
  check,
  ...(expected === null || expected === undefined ? {} : { expected }),
  ...(seen === null || seen === undefined ? {} : { seen })
})

/** A message that a verdict states by its method or its status, else `value` as a text. */
const said = (value: unknown): string | undefined => {
  if (value === undefined || value === null) return undefined
  if (typeof value === "string") return value
  const { cseq_method, kind, method, reason, status } = object(value)
  switch (kind) {
    case "request":
      return String(method)
    case "response":
      return `${titleOf({ method: String(cseq_method ?? ""), status: Number(status) }).trim()}${reason === undefined ? "" : ` (${reason})`}`
    case "unreadable":
      return "a message that does not read"
    default:
      return Array.isArray(value) ? value.map(said).join(", ") : JSON.stringify(value)
  }
}

const milliseconds = (value: unknown): string | undefined => (value === undefined ? undefined : `${String(value)} ms`)

/** The keys of a verdict's failure that {@link worded} reads by name. */
const NAMED = new Set([
  "failure", "step", "leg", "from_leg", "actor", "gated_on", "arrived", "expected", "bound", "observed", "declared_ms", "observed_ms", "within_ms", "budget_ms", "reason", "detail"
])

/** What `failure` states beside, a key and its value each. */
const beside = (failure: Json, step: (id: unknown) => unknown): ReadonlyArray<string> =>
  Object.entries(failure).filter(([key]) => !NAMED.has(key)).map(([key, value]) => {
    const told = said(Array.isArray(value) ? value.map(step) : value)
    return key.endsWith("_ms") ? `${key.slice(0, -3).replaceAll("_", " ")} ${told} ms` : key === "open" ? told! : `${key.replaceAll("_", " ")} ${told}`
  })

/** The step a check names as its site. */
const STEP = /^step "(.+)"$/

const checkWorded = ({ expected, field, observed, op, site }: Json, anchored: (step: unknown) => string | undefined): Failure => {
  const at = String(site ?? "call")
  const value = op === "absent" ? "absent" : op === "exists" ? "present" : op === "regex" ? `a match of ${said(expected)}` : said(expected)
  return reason(`${anchored(STEP.exec(at)?.[1]) ?? at} ${String(field)}`, value, said(observed))
}

/** Whether `failure` is a wait that the bound of the run ended. */
const isBound = ({ budget_ms, failure, within_ms }: Json, within: number | undefined): boolean =>
  within !== undefined && (failure === "expect-timed-out" ? within_ms : failure === "settle-timed-out" ? budget_ms : undefined) === Math.round(within * 1000)

/** One failure of a verdict as a reason. */
const worded = (failure: Json, { document, within }: Read): Failure => {
  const anchored = (step: unknown) => (typeof step === "string" ? anchorOf(document, step)?.anchor : undefined)
  if (failure["failure"] === "check-failed") return checkWorded(failure, anchored)
  const where = anchored(failure["step"]) ?? failure["leg"] ?? failure["from_leg"] ?? failure["actor"]
  const expected = said(failure["gated_on"] ?? failure["expected"] ?? failure["bound"]) ?? milliseconds(failure["declared_ms"])
  const came = said(failure["arrived"] ?? failure["observed"]) ?? milliseconds(failure["observed_ms"])
  const why = came !== undefined && failure["gated_on"] !== undefined && came !== expected ? undefined : said(failure["reason"] ?? failure["detail"])
  const bound = isBound(failure, within)
  const nothing = failure["within_ms"] === undefined ? undefined : bound ? "nothing" : `nothing within ${Number(failure["within_ms"]) / 1000} s`
  const seen = [came, nothing, ...beside(failure, (id) => anchored(id) ?? id), why, bound ? `the run's \`within\` of ${within} s ran out` : undefined]
    .filter((part) => part !== undefined).join("; ")
  return reason([where, failure["failure"]].filter((part) => part !== undefined).join(" "), expected, seen === "" ? undefined : seen)
}

/** The anchor of a check that is a finding of the RFC audit. */
const RFC = "rfc"

const checksOf = (result: Reasoned, read: Read): ReadonlyArray<Failure> => {
  const { failures } = object(read.verdict)
  return failedChecksOf(result).map((check): Failure => {
    if (check.anchor === RFC) return { ...reason(RFC, undefined, check.seen), rfc: check.field }
    const failure = check.failure === undefined || !Array.isArray(failures) ? undefined : failures[check.failure]
    if (failure !== undefined) return worded(object(failure), read)
    const own = `${check.anchor}: `
    const seen = check.seen?.startsWith(own) ? check.seen.slice(own.length) : check.seen
    return reason(check.field === "*" ? check.anchor : `${check.anchor} ${check.field}`, check.expected, seen)
  })
}

/** The claims of `result` that kept it from a pass: nothing on its lane answers them. */
export const unansweredClaimsOf = ({ cell, skipped }: Reasoned): ReadonlyArray<string> =>
  skipped !== undefined && ranUnchecked(skipped) ? cell.notRequested ?? [] : []

const collectedOf = ({ answered = [], collected = [] }: Reasoned): ReadonlyArray<Failure> => [
  ...Verification.failing(collected).map(({ detail, message, name }) => reason(name, detail?.expected, detail?.seen ?? message)),
  ...[...answered, ...collected].filter((line) => line.answer === "not-checkable" && Verification.decides(line))
    .map(({ message, name }) => reason(name, undefined, `not checkable: ${message ?? "no reason stated"}`))
]

/**
 * Why `result` did not pass: why no call was judged, on an error; the claims
 * nothing answers; its failed checks; what its collectors found wrong or could
 * not check. Its message where none states a reason.
 */
export const reasonsOf = (result: Reasoned, read: Read): ReadonlyArray<Failure> => {
  const message = reason("run", undefined, result.message.trim())
  const found = [
    ...(result.status === "error" && message.seen !== "" ? [message] : []),
    ...unansweredClaimsOf(result).map((claim) => reason(`claim ${claim}`, undefined, read.unanswered(claim))),
    ...checksOf(result, read),
    ...collectedOf(result)
  ]
  const distinct = [...new Map(found.map((one) => [JSON.stringify(one), one])).values()]
  return distinct.length > 0 ? distinct : [message]
}

export * as RunReasons from "./run-reasons.ts"
