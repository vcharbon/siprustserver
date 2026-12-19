/**
 * A failed header check, or a header confrontation row no rule or declaration
 * answers, as a main error states it: the header, what happened to it on the
 * wire, and the message it rode. Its text is `header lost: <name> on
 * <message>`: the name lowercased, an item selector's index kept (`via[1]`),
 * the message `<status> to <method>` or the request's method, and absent
 * where no confrontation record at the check's step states it. The detail's
 * entry of a changed header adds the values, `(<expected> → <observed>)`. A
 * check on no header, or whose header could not be read or compared, is no
 * header failure.
 */
import type * as Bundle from "./bundle/index.js"
import type * as Records from "./confrontation.js"
import * as HeaderDelta from "./header-delta.js"
import * as HeaderName from "./header-name.js"

/**
 * What the SUT did to the header: dropped it, sent another value, sent one the
 * check wants absent, or (a confrontation row, `header-delta.ts`) carried it on
 * one side where it never reached the SUT, or relayed one the capture did not.
 */
export type HeaderChange = "lost" | "changed" | "added" | "moved" | "relayed onward"

const CHANGES: ReadonlyArray<HeaderChange> = ["lost", "changed", "added", "moved", "relayed onward"]

/** A row's delta in a main error's words: a rewritten header is `changed`. */
const CHANGE_OF_DELTA: Readonly<Record<HeaderDelta.HeaderDelta, HeaderChange>> = {
  lost: "lost",
  moved: "moved",
  "relayed-onward": "relayed onward",
  rewritten: "changed"
}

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
  /** The canonical headers the main error names (`MainError.headers`), the key its failures group under. */
  readonly headers?: ReadonlyArray<string> | undefined
}

type CheckFailed = Extract<Bundle.Failure, { readonly failure: "check-failed" }>

/** How a main error's detail separates the header failures it lists. */
export const SEPARATOR = "; "

const CHANGE_WORDS = CHANGES.join("|")

/** A {@link SEPARATOR} that starts another entry, so a value an entry states may hold one. */
const ENTRY_START = new RegExp(`; (?=header (?:${CHANGE_WORDS}): )`)

const SELECTOR = /^header\(([^)]+)\)(\[\d+\])?$/

const STEP_SITE = /^step "(.+)"$/

const TEXT = new RegExp(`^header (${CHANGE_WORDS}): (\\S+)(?: on (\\S+(?: to \\S+)?))?(?: \\(.*\\))?$`, "s")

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

/** What happened to the header and where, the header unnamed: `lost on 404 to INVITE`. */
const changeOn = (failure: HeaderFailure): string => `${failure.change}${on(failure)}`

const ITEM_SELECTOR = /\[\d+\]$/

/** The canonical header `failure` names: its item selector dropped, a compact form resolved. */
export const headerOf = (failure: HeaderFailure): string => HeaderName.canonical(failure.name.replace(ITEM_SELECTOR, ""))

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

/**
 * A header confrontation row as a header failure: its canonical name, its
 * delta in a main error's words, the message its scope names; undefined for a
 * row of another kind or one neither side carries.
 */
export const ofRecord = (record: Records.ConfrontationRecord): HeaderFailure | undefined => {
  const name = HeaderDelta.nameOf(record)
  const delta = HeaderDelta.kindOf(record)
  if (name === undefined || delta === undefined) return undefined
  return { name, change: CHANGE_OF_DELTA[delta], message: messageOfScope(record.scope) }
}

/** A row's entry in a main error's detail: its {@link text}, then for a changed header ` (<captured> → <replayed>)`. */
export const entryOfRecord = (record: Records.ConfrontationRecord): string | undefined => {
  const header = ofRecord(record)
  if (header === undefined) return undefined
  return header.change === "changed"
    ? `${text(header)} (${record.captured.join(", ")} → ${record.replayed.join(", ")})`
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
export interface MessageGroup<A> {
  readonly failure: HeaderFailure
  readonly cells: ReadonlyArray<A>
}

/** The cells listing a failure of one header, and those cells by change and message. */
export interface Group<A> {
  readonly name: string
  readonly cells: ReadonlyArray<A>
  readonly messages: ReadonlyArray<MessageGroup<A>>
}

/** `groups` of most cells first, as many in the order they came. */
const byCells = <G extends { readonly cells: ReadonlyArray<unknown> }>(groups: ReadonlyArray<G>): ReadonlyArray<G> =>
  groups.map((group, at) => ({ group, at }))
    .sort((a, b) => b.group.cells.length - a.group.cells.length || a.at - b.at)
    .map(({ group }) => group)

const push = <A>(cells: Array<A>, cell: A): void => {
  if (!cells.includes(cell)) cells.push(cell)
}

/**
 * The header failures of `cells`, one group per header its main error names
 * ({@link Stated.headers}), the group of most cells first, groups of as many
 * cells in the order their first cell came; each group's cells by change and
 * message the same way, an entry counted under the header it names
 * ({@link headerOf}). A cell listing a header several times counts in its
 * group once; one whose main error names no header is in no group.
 */
export const groups = <A>(
  cells: ReadonlyArray<A>,
  errorOf: (cell: A) => Stated | null
): ReadonlyArray<Group<A>> => {
  const byName = new Map<string, { cells: Array<A>; messages: Map<string, { failure: HeaderFailure; cells: Array<A> }> }>()
  for (const cell of cells) {
    const error = errorOf(cell)
    const failures = ofMainError(error)
    for (const name of error?.headers ?? []) {
      const group = byName.get(name) ?? { cells: [], messages: new Map() }
      push(group.cells, cell)
      for (const failure of failures.filter((one) => headerOf(one) === name)) {
        const key = changeOn(failure)
        const message = group.messages.get(key) ?? { failure, cells: [] }
        push(message.cells, cell)
        group.messages.set(key, message)
      }
      byName.set(name, group)
    }
  }
  return byCells([...byName].map(([name, group]) => ({ name, cells: group.cells, messages: byCells([...group.messages.values()]) })))
}

const cellsText = (count: number): string => `${count} cell${count === 1 ? "" : "s"}`

/** A message group as a header's group lists it, `lost on 404 to INVITE: 13 cells`. */
export const messageLine = <A>(group: MessageGroup<A>): string =>
  `${changeOn(group.failure)}: ${cellsText(group.cells.length)}`

/** A group as a summary heads it, `x-example: 14 cells (lost on 404 to INVITE: 13 cells, moved on BYE: 1 cell)`. */
export const groupLine = <A>(group: Group<A>): string =>
  `${group.name}: ${cellsText(group.cells.length)} (${group.messages.map(messageLine).join(", ")})`
