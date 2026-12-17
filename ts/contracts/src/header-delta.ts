/**
 * What a system under test did to one header against the capture, as a header
 * confrontation row states it, and the message the row rode, in the form a
 * per-system header-delta file declares them.
 *
 * - `lost`: the capture carried it, the replay did not, and it reached the system;
 * - `relayed-onward`: the replay carried it, the capture did not, and it reached the system;
 * - `moved`: one side carried it and it never reached the system;
 * - `rewritten`: both sides carried it, with other values.
 *
 * The message is `initial INVITE`, `re-INVITE`, a request's method, or
 * `<class> to <method>` for a response (`4xx to INVITE`): a declaration names
 * a status class, never one status.
 */
import * as Schema from "effect/Schema"
import type * as Records from "./confrontation.js"

export const HeaderDelta = Schema.Literals(["lost", "moved", "relayed-onward", "rewritten"])
export type HeaderDelta = typeof HeaderDelta.Type

/** The sides of a header row the delta is read off. */
export interface Sides {
  readonly captured: ReadonlyArray<string>
  readonly replayed: ReadonlyArray<string>
  /** Whether the capture shows the header reaching the system under test. */
  readonly inbound: boolean
}

/** The delta a header row states; undefined for a row neither side carries. */
export const kindOf = (row: Sides): HeaderDelta | undefined => {
  const captured = row.captured.length > 0
  const replayed = row.replayed.length > 0
  if (captured && replayed) return "rewritten"
  if (!captured && !replayed) return undefined
  if (!row.inbound) return "moved"
  return captured ? "lost" : "relayed-onward"
}

/** A response status's class, `4xx`. */
export const statusClass = (status: number): string => `${Math.floor(status / 100)}xx`

/**
 * The message a confrontation scope names, as a declaration names it:
 * `initial-invite` is `initial INVITE`, `request:INVITE:in-dialog` is
 * `re-INVITE`, any other request its method, `response:404:INVITE` is
 * `4xx to INVITE`; undefined for an empty or unknown scope.
 */
export const messageOf = (scope: string): string | undefined => {
  const [kind, first, second] = scope.split(":")
  if (kind === "initial-invite") return "initial INVITE"
  if (kind === "request" && first === "INVITE") return second === "in-dialog" ? "re-INVITE" : "initial INVITE"
  if (kind === "request" && first !== undefined && first !== "") return first
  const status = Number(first)
  if (kind === "response" && Number.isInteger(status) && second !== undefined && second !== "") {
    return `${statusClass(status)} to ${second}`
  }
  return undefined
}

/** The canonical header name a row's signature states (`header:<name>:<scope>`); undefined for a row of another kind. */
export const nameOf = (record: Pick<Records.ConfrontationRecord, "kind" | "signature">): string | undefined =>
  record.kind === "header" ? record.signature.split(":")[1] : undefined

/** The rule-hit family a declared row counts its declaration under, its key as the rule, bucket `matched`. */
export const HITS_FAMILY = "declared"

/** A declaration as the unused count reads it: its text, and whether a declared row's {@link key} falls under it. */
export interface Covering {
  readonly text: string
  readonly covers: (key: string) => boolean
}

/** The texts of the `declared` no hit of `hits` counts as matched, in the declarations' order. */
export const unmatched = (
  declared: ReadonlyArray<Covering>,
  hits: ReadonlyArray<{ readonly family: string; readonly rule: string }>
): ReadonlyArray<string> => {
  const matched = [...new Set(hits.filter((hit) => hit.family === HITS_FAMILY).map((hit) => hit.rule))]
  return declared.filter((one) => !matched.some(one.covers)).map((one) => one.text)
}

/** The key a declaration and the rows it matches share, `<header>|<message>|<delta>`. */
export const key = (header: string, message: string, delta: HeaderDelta): string => `${header}|${message}|${delta}`

/** A header row's {@link key}; undefined for a row of another kind or one whose message or delta cannot be read. */
export const keyOf = (record: Records.ConfrontationRecord): string | undefined => {
  const name = nameOf(record)
  const message = messageOf(record.scope)
  const delta = kindOf(record)
  return name === undefined || message === undefined || delta === undefined ? undefined : key(name, message, delta)
}
