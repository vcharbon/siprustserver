/**
 * What a case checks, as the case details list it: every check the newest run
 * that judged the case states for it, in its order, each marked per lane of
 * that run: failed where a failed check of the lane is its own, not checked
 * where the lane's line answering a gate check reads `not-checked`, passed
 * where the lane judged the case otherwise, none where it did not. A gate every
 * cell runs (the post-run cleanup, the RFC audit) is not requested, never
 * passed, where the lane's result states its lines and holds none of the
 * gate's: its lane reads no source for it.
 *
 * A failed check is the listed check's own where both name one flow step: of
 * its field (the one whose expected value it states, where several share the
 * field), else the step's `*`. Without a step, a listed check of no step at its
 * anchor takes it, by field or `*`. A failed check no listed one takes, and a
 * lane that failed without naming a check, follow the list, so every failure
 * shows.
 */
import type { Campaign, CampaignCheck, CampaignChecked, CampaignResult } from "./api.ts"
import { failedChecks, judgedIn, resultOf } from "./campaign-facets.ts"

export type Mark = "pass" | "failure" | "not-checked" | "none" | "not-requested"

export interface CheckRow extends CampaignChecked {
  readonly marks: Readonly<Record<string, Mark>>
}

export interface CheckList {
  /** The run the list and its marks are read in; undefined where no run judged the case. */
  readonly run: number | undefined
  readonly rows: readonly CheckRow[]
}

/** The index of the listed check `failed` is the failure of; -1 where none is. */
export const ownerOf = (listed: readonly CampaignChecked[], failed: CampaignCheck): number => {
  const step = failed.step ?? null
  if (step !== null) {
    const same = listed.flatMap((row, at) => (row.step === step && row.field === failed.field ? [at] : []))
    if (same.length > 0) return same.find((at) => listed[at]!.expected === failed.expected) ?? same[0]!
    return listed.findIndex((row) => row.step === step && row.field === "*")
  }
  const exact = listed.findIndex((row) => row.step === null && row.anchor === failed.anchor && row.field === failed.field)
  return exact >= 0 ? exact : listed.findIndex((row) => row.step === null && row.anchor === failed.anchor && row.field === "*")
}

/** The row a lane that failed without naming a check is marked on. */
const UNNAMED: CampaignChecked = { step: null, anchor: "call", field: "verdict", op: "", expected: null }

/** The line each gate every cell runs is answered on, by the gate's anchor: a stored row naming no `line` reads it here. */
const GATE_LINES: Readonly<Record<string, string>> = { "post-run cleanup": "cleanup", rfc: "rfc-audit" }

/** The line answering the gate `row`: the one it names, else its anchor's when it names no step; undefined for any other row. */
export const gateLineOf = (row: CampaignChecked): string | undefined =>
  row.line ?? (row.step === null ? GATE_LINES[row.anchor] : undefined)

/**
 * Whether the gate `row` was not requested of `result`: its lines are
 * stated and hold none answering the gate ({@link gateLineOf}), as on a lane
 * that reads no source for it.
 */
const unrequested = (row: CampaignChecked, result: CampaignResult | undefined): boolean => {
  const line = gateLineOf(row)
  return line !== undefined && result?.lines !== undefined && !result.lines.some((one) => one.name === line)
}

export const checkList = (view: Campaign, caseId: string, lanes: readonly string[]): CheckList => {
  const run = view.runs.find((r) => judgedIn(r, lanes, caseId))
  const listed = run?.checked[caseId] ?? []
  const judged = new Set<string>()
  const unchecked = new Map<string, ReadonlySet<string>>()
  const failedAt = new Map<number, Set<string>>()
  const extra: Array<{ readonly check: CampaignChecked; readonly lanes: Set<string> }> = []
  const addExtra = (check: CampaignChecked, lane: string) => {
    const known = extra.find((e) => e.check.anchor === check.anchor && e.check.field === check.field && e.check.step === check.step)
    if (known !== undefined) known.lanes.add(lane)
    else extra.push({ check, lanes: new Set([lane]) })
  }
  for (const lane of lanes) {
    const result = resultOf(run, lane, caseId)
    if (result === undefined || result.outcome === "error") continue
    judged.add(lane)
    unchecked.set(lane, new Set((result.lines ?? []).filter((line) => line.answer === "not-checked").map((line) => line.name)))
    const failed = failedChecks(result)
    if (result.outcome === "failure" && failed.length === 0) addExtra(UNNAMED, lane)
    for (const check of failed) {
      const at = ownerOf(listed, check)
      if (at >= 0) failedAt.set(at, (failedAt.get(at) ?? new Set()).add(lane))
      else addExtra({ step: check.step ?? null, anchor: check.anchor, field: check.field, op: "", expected: check.expected }, lane)
    }
  }
  const markOf = (lane: string, failed: ReadonlySet<string> | undefined, line?: string): Mark =>
    !judged.has(lane)
      ? "none"
      : failed?.has(lane) === true
      ? "failure"
      : line !== undefined && unchecked.get(lane)?.has(line) === true
      ? "not-checked"
      : "pass"
  const gateMarkOf = (row: CampaignChecked, lane: string, failed: ReadonlySet<string> | undefined): Mark => {
    const mark = markOf(lane, failed, gateLineOf(row))
    return mark === "pass" && unrequested(row, resultOf(run, lane, caseId)) ? "not-requested" : mark
  }
  return {
    run: run?.id,
    rows: [
      ...listed.map((row, at) => ({
        ...row,
        marks: Object.fromEntries(lanes.map((lane) => [lane, gateMarkOf(row, lane, failedAt.get(at))]))
      })),
      ...extra.map(({ check, lanes: on }) => ({ ...check, marks: Object.fromEntries(lanes.map((lane) => [lane, markOf(lane, on)])) }))
    ]
  }
}
