/**
 * The replay summary: one line per cell the invocation ran — how it ended,
 * its first failing step and main error — beside the call's current run (the
 * current population's, on the lane), failures first, under one line counting
 * what moved against it, then the cells' header failures grouped by header and
 * message, then the lane's header-delta declarations no cell matched. Read off
 * the store, so it is the same reading a comparison makes of the two sets.
 */
import { HeaderDelta, HeaderFailure } from "@sip/contracts"
import { Compare, RuleHits, RunSets, Selector, StoreBinding } from "@sip/store"
import * as Effect from "effect/Effect"
import * as Option from "effect/Option"
import { CellHost } from "../deployment/index.js"
import { errorLine, outcomeOf } from "./compare-report.js"

const keyOf = (cell: Pick<Compare.Cell, "capture" | "caseId">): string => `${cell.capture}/${cell.caseId}`

/** Failures first, then passes, then the cells a lane block kept from running; input order within each. */
const rank = (cell: Compare.Cell): number => (cell.skipped !== null ? 2 : cell.passed ? 1 : 0)

const said = (cell: Compare.Cell): string => `${outcomeOf(cell)}${errorLine(cell)}`

/** The summary of `own` (this invocation's cells) against `current` (keyed `capture/case`), labelled `label`. */
export const lines = (
  own: ReadonlyArray<Compare.Cell>,
  current: ReadonlyMap<string, Compare.Cell>,
  label: string
): ReadonlyArray<string> => {
  const skipped = own.filter((cell) => cell.skipped !== null).length
  const failed = own.filter((cell) => cell.skipped === null && !cell.passed).length
  const passed = own.length - skipped - failed
  let moved = 0
  let unchanged = 0
  let never = 0
  for (const cell of own) {
    const then = current.get(keyOf(cell))
    if (then === undefined) never += 1
    else if (Compare.classOf(then, cell) === "unchanged") unchanged += 1
    else moved += 1
  }
  const ordered = own.map((cell, at) => ({ cell, at })).sort((a, b) => rank(a.cell) - rank(b.cell) || a.at - b.at)
  const headers = HeaderFailure.groups(own, (cell) => cell.mainError)
  return [
    `[summary] ${own.length} cell(s): ${failed} failed, ${passed} passed${skipped === 0 ? "" : `, ${skipped} skipped`}; ` +
    `against ${label}: ${moved} moved, ${unchanged} unchanged, ${never} never ran there`,
    ...ordered.map(({ cell }) => {
      const then = current.get(keyOf(cell))
      return `  ${cell.caseId}  ${said(cell)}  run${cell.runId}  |  ` +
        (then === undefined ? `${label}: never ran` : `${label} run${then.runId} ${said(then)}`)
    }),
    ...(headers.length === 0 ? [] : ["[summary] header failures:"]),
    ...headers.flatMap((group) => [
      `  ${HeaderFailure.groupLine(group)}`,
      ...group.cells.map((cell) => `    ${cell.caseId} run${cell.runId}`)
    ])
  ]
}

/**
 * The declarations of `declared` no hit of `hits` (the runs' rule hits)
 * matched, a count line and one line per declaration; nothing where the lane
 * declares none, one line where they did not read.
 */
export const unusedLines = (
  declared: CellHost.Declarations | string | undefined,
  hits: ReadonlyArray<{ readonly family: string; readonly rule: string }>
): ReadonlyArray<string> => {
  if (declared === undefined) return []
  if (typeof declared === "string") return [`[summary] header declarations not read: ${declared}`]
  const unused = HeaderDelta.unmatched(declared.declarations, hits)
  return [`[summary] unused header declarations (${declared.sut}): ${unused.length}`, ...unused.map((text) => `  ${text}`)]
}

/**
 * The summary of the runs `ran` names (the invocation's sweep or job) against
 * the current population's runs of the same calls on `lane`, closed by the
 * lane's declarations those runs never matched.
 */
export const read = Effect.fn("ReplaySummary.read")(function*(ran: string, lane: string) {
  const sets = yield* RunSets.Service
  const label = yield* StoreBinding.current
  const own = yield* StoreBinding.parse(ran)
  const current = yield* StoreBinding.parse(label)
  if (Selector.isRefused(own)) return [`[summary] ${own.refused}`]
  if (Selector.isRefused(current)) return [`[summary] ${current.refused}`]
  const mine = yield* sets.pair(own, own, 0)
  const against = yield* sets.pair(own, Selector.onLane(current, lane), 0)
  const host = yield* Effect.serviceOption(CellHost.Service)
  const declared = Option.isNone(host) || host.value.declarations === undefined
    ? undefined
    : yield* host.value.declarations(lane)
  const hits = declared === undefined || typeof declared === "string"
    ? []
    : yield* (yield* RuleHits.Service).totalsOf(mine.after.cells.map((cell) => cell.runId))
  return [
    ...lines(mine.after.cells, new Map(against.after.cells.map((cell) => [keyOf(cell), cell])), label),
    ...unusedLines(declared, hits)
  ]
})
