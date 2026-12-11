/**
 * A failed header check as a main error states it: the header, what happened
 * to it on the wire, and the message it rode. Its text is the grouping key a
 * store row holds, `header lost: <name> on <message>`: the name lowercased,
 * an item selector's index kept (`via[1]`), the message `<status> to <method>`
 * or the request's method, and absent where no confrontation record at the
 * check's step states it. The detail's entry of a changed header adds the
 * values, `(<expected> → <observed>)`. A check on no header, or whose header
 * could not be read or compared, is no header failure.
 */
import type * as Bundle from "./bundle/index.js"
import type * as Records from "./confrontation.js"

/** What the SUT did to the header: dropped it, sent another value, or sent one the check wants absent. */
export type HeaderChange = "lost" | "changed" | "added"

const CHANGES: ReadonlyArray<HeaderChange> = ["lost", "changed", "added"]

export interface HeaderFailure {
  readonly name: string
  readonly change: HeaderChange
  /** `404 to INVITE`, `BYE`; null where no record states the message. */
  readonly message: string | null
}

/** The fields of a main error a header failure is read back from. */
export interface Stated {
  readonly kind: string
  readonly rule: string | null
  readonly detail: string
}

type CheckFailed = Extract<Bundle.Failure, { readonly failure: "check-failed" }>

/** How a main error's detail separates the header failures it lists. */
export const SEPARATOR = "; "

/** A {@link SEPARATOR} that starts another entry, so a value an entry states may hold one. */
const ENTRY_START = /; (?=header (?:lost|changed|added): )/

const SELECTOR = /^header\(([^)]+)\)(\[\d+\])?$/

const STEP_SITE = /^step "(.+)"$/

const TEXT = /^header (lost|changed|added): (\S+)(?: on (\S+(?: to \S+)?))?(?: \(.*\))?$/s

/** The interpreter's observed values that state no header value: the check could not compare. */
const NO_VALUE = ["unreadable: ", "pattern does not compile: ", "the check states no value"]

const changeOf = (failure: CheckFailed): HeaderChange | undefined => {
  if (NO_VALUE.some((prefix) => failure.observed.startsWith(prefix))) return undefined
  if (failure.op === "absent") return "added"
  return failure.observed === "absent" ? "lost" : "changed"
}

/** The step a check's site names (`step "<id>"`); null for a site that is no step. */
export const stepOfSite = (site: string): string | null => STEP_SITE.exec(site)?.[1] ?? null

/**
 * The message a confrontation record's scope names: `response:404:INVITE` is
 * `404 to INVITE`, `request:BYE[:in-dialog]` is `BYE`, `initial-invite` is
 * `INVITE`, `request:INVITE:in-dialog` is `re-INVITE`; null for an empty or
 * unknown scope.
 */
export const messageOfScope = (scope: string): string | null => {
  const [kind, first, second] = scope.split(":")
  if (kind === "initial-invite") return "INVITE"
  if (kind === "request" && first === "INVITE" && second === "in-dialog") return "re-INVITE"
  if (kind === "request" && first !== undefined && first !== "") return first
  if (kind === "response" && first !== undefined && second !== undefined) return `${first} to ${second}`
  return null
}

/**
 * The message at `step` as the records state it: the scope of that header's
 * own record, else of any header record at the step.
 */
const messageAt = (
  step: string | null,
  name: string,
  records: ReadonlyArray<Records.ConfrontationRecord>
): string | null => {
  if (step === null) return null
  const headers = records.filter((r) => r.kind === "header" && r.step === step && r.scope !== "")
  const own = headers.find((r) => r.name.toLowerCase() === name)
  return messageOfScope((own ?? headers[0])?.scope ?? "")
}

/** `failure` as a header failure; undefined for any other failure. */
export const of = (
  failure: Bundle.Failure,
  records: ReadonlyArray<Records.ConfrontationRecord>
): HeaderFailure | undefined => {
  if (failure.failure !== "check-failed") return undefined
  const selector = SELECTOR.exec(failure.field)
  const change = changeOf(failure)
  const header = selector?.[1]?.toLowerCase()
  if (selector === null || header === undefined || change === undefined) return undefined
  return {
    name: `${header}${selector[2] ?? ""}`,
    change,
    message: messageAt(stepOfSite(failure.site), header, records)
  }
}

const on = (failure: HeaderFailure): string => (failure.message === null ? "" : ` on ${failure.message}`)

/** The main error's text of one header failure, `header lost: <name> on <message>`. */
export const text = (failure: HeaderFailure): string => `header ${failure.change}: ${failure.name}${on(failure)}`

/**
 * `failure`'s entry in a main error's detail: its {@link text}, then for a
 * changed header ` (<expected> → <observed>)`; undefined for a failure that
 * is no header failure.
 */
export const entryOf = (
  failure: Bundle.Failure,
  records: ReadonlyArray<Records.ConfrontationRecord>
): string | undefined => {
  if (failure.failure !== "check-failed") return undefined
  const header = of(failure, records)
  if (header === undefined) return undefined
  return header.change === "changed"
    ? `${text(header)} (${failure.expected} → ${failure.observed})`
    : text(header)
}

/** One text {@link text} or {@link entryOf} wrote, read back without the values; undefined for any other text. */
export const parse = (said: string): HeaderFailure | undefined => {
  const match = TEXT.exec(said)
  const change = CHANGES.find((one) => one === match?.[1])
  const name = match?.[2]
  if (change === undefined || name === undefined) return undefined
  return { change, name, message: match?.[3] ?? null }
}

/** The header failures a main error lists, the leading one first; none where it states another failure. */
export const ofMainError = (error: Stated | null): ReadonlyArray<HeaderFailure> => {
  if (error === null || error.kind !== "failure" || error.rule === null || parse(error.rule) === undefined) return []
  return error.detail.split(ENTRY_START).flatMap((said) => parse(said) ?? [])
}

/** The cells listing one header failure, in the order they were given. */
export interface Group<A> {
  readonly failure: HeaderFailure
  readonly cells: ReadonlyArray<A>
}

/**
 * The header failures of `cells` grouped by header, change and message, the
 * group of most cells first, groups of as many cells in the order their first
 * cell came. A cell listing several failures counts in each group, once.
 */
export const groups = <A>(
  cells: ReadonlyArray<A>,
  errorOf: (cell: A) => Stated | null
): ReadonlyArray<Group<A>> => {
  const byText = new Map<string, { failure: HeaderFailure; cells: Array<A> }>()
  for (const cell of cells) {
    for (const failure of ofMainError(errorOf(cell))) {
      const key = text(failure)
      const group = byText.get(key) ?? { failure, cells: [] }
      if (!group.cells.includes(cell)) group.cells.push(cell)
      byText.set(key, group)
    }
  }
  return [...byText.values()]
    .map((group, at) => ({ group, at }))
    .sort((a, b) => b.group.cells.length - a.group.cells.length || a.at - b.at)
    .map(({ group }) => group)
}

/** A group as a summary heads it, `x-example lost on 404 to INVITE: 13 cells`. */
export const groupLine = <A>(group: Group<A>): string =>
  `${group.failure.name} ${group.failure.change}${on(group.failure)}: ` +
  `${group.cells.length} cell${group.cells.length === 1 ? "" : "s"}`
