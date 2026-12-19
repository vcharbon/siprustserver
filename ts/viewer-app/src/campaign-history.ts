/**
 * A campaign over its runs, oldest first: the run grid (one row per group, a
 * case under each of its groups, under its family where it has none, one cell per run × lane holding the row's worst verdict,
 * failure over error over a pass with stated differences over pass), and one case's history (its verdict per run
 * and lane, the run labels that changed from the run before, and one flip row
 * per lane × check it ever failed, the runs where the verdict changed marked),
 * over the latest runs the case ran in on one of the lanes at least.
 */
import type { Campaign, CampaignCase, CampaignGridPage, CampaignResult } from "./api.ts"
import { checkKey, failedChecks, resultOf } from "./campaign-facets.ts"

/** A cell's verdict: its outcome, a pass with stated differences apart (`stated`), `none` where it did not run. */
export type Verdict = CampaignResult["outcome"] | "stated" | "none"

const RANK: Readonly<Record<Verdict, number>> = { failure: 4, error: 3, stated: 2, pass: 1, none: 0 }

/** `result`'s verdict, `none` where there is no result. */
export const verdictOf = (result: CampaignResult | undefined): Verdict =>
  result === undefined ? "none" : result.status === "pass, with stated differences" ? "stated" : result.outcome

/** The worse of two verdicts. */
export const worse = (a: Verdict, b: Verdict): Verdict => (RANK[b] > RANK[a] ? b : a)

export interface GridCell {
  readonly run: number
  readonly lane: string
  readonly worst: Verdict
  readonly failing: number
  /** Of the cases that ran, those passing with stated differences. */
  readonly stated: number
  readonly ran: number
}

export interface GridRow {
  /** The group, or the family of cases in no group. */
  readonly name: string
  readonly cells: readonly GridCell[]
  readonly cases: ReadonlyArray<{ readonly caseId: string; readonly cells: readonly GridCell[] }>
}

export interface Grid {
  /** The run ids, oldest first. */
  readonly runs: readonly number[]
  readonly rows: readonly GridRow[]
}

const chronological = (view: Campaign) => [...view.runs].sort((a, b) => a.id - b.id)

/** The grid rows a case is under: its groups, else its family. */
export const rowsOf = (c: CampaignCase): readonly string[] => (c.groups.length > 0 ? c.groups : [c.family])

const VERDICT: Readonly<Record<string, Verdict>> = { p: "pass", s: "stated", f: "failure", e: "error" }

/** The grid of `page` on `lanes`: one row per group of its cases, one cell per run × lane. */
export const grid = (page: CampaignGridPage, lanes: readonly string[]): Grid => {
  const names = [...new Set(page.cases.flatMap(rowsOf))].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
  const codes = new Map(page.cells.map((cell) => [`${cell.run}\u0000${cell.lane}`, cell.outcomes]))
  const position = new Map(page.cases.map((c, at) => [c.caseId, at]))
  const cellOf = (caseIds: readonly string[], run: number, lane: string): GridCell => {
    const outcomes = codes.get(`${run}\u0000${lane}`) ?? ""
    let worst: Verdict = "none"
    let failing = 0
    let stated = 0
    let ran = 0
    for (const caseId of caseIds) {
      const verdict: Verdict = VERDICT[outcomes[position.get(caseId) ?? -1] ?? "-"] ?? "none"
      worst = worse(worst, verdict)
      if (verdict !== "none") ran += 1
      if (verdict === "failure" || verdict === "error") failing += 1
      if (verdict === "stated") stated += 1
    }
    return { run, lane, worst, failing, stated, ran }
  }
  const cellsOf = (caseIds: readonly string[]) => lanes.flatMap((lane) => page.runs.map((run) => cellOf(caseIds, run, lane)))
  return {
    runs: [...page.runs],
    rows: names.map((name) => {
      const caseIds = page.cases.filter((c) => rowsOf(c).includes(name)).map((c) => c.caseId)
      return { name, cells: cellsOf(caseIds), cases: caseIds.map((caseId) => ({ caseId, cells: cellsOf([caseId]) })) }
    })
  }
}

export interface Flip {
  readonly lane: string
  readonly key: string
  /** Per run: `✓` passed, `✗` failed, `—` not judged. */
  readonly marks: readonly string[]
  /** The runs whose mark differs from the last judged one before. */
  readonly changedAt: readonly number[]
  /** Per run, what was seen where it failed. */
  readonly seen: ReadonlyArray<string | null>
}

export interface History {
  /** The runs shown, oldest first: the latest the case ran in, at most the limit. */
  readonly runs: readonly number[]
  /** The runs the case ran in left out by the limit. */
  readonly hidden: number
  readonly verdicts: Readonly<Record<string, readonly Verdict[]>>
  /** Per run, the labels whose value differs from the shown run before. */
  readonly changed: ReadonlyArray<readonly string[]>
  readonly flips: readonly Flip[]
}

export const history = (
  view: Campaign,
  caseId: string,
  lanes: readonly string[],
  limit: number = Number.POSITIVE_INFINITY
): History => {
  const ran = chronological(view).filter((run) => lanes.some((lane) => resultOf(run, lane, caseId) !== undefined))
  const runs = ran.slice(Math.max(0, ran.length - limit))
  const verdicts: Record<string, Array<Verdict>> = {}
  const keys: Array<{ lane: string; key: string }> = []
  for (const lane of lanes) {
    verdicts[lane] = runs.map((run) => verdictOf(resultOf(run, lane, caseId)))
    for (const run of runs) {
      const result = resultOf(run, lane, caseId)
      if (result === undefined || result.outcome !== "failure") continue
      for (const check of failedChecks(result)) {
        const key = checkKey(check)
        if (!keys.some((k) => k.lane === lane && k.key === key)) keys.push({ lane, key })
      }
    }
  }
  const changed = runs.map((run, at) => {
    const before = runs[at - 1]
    if (before === undefined) return []
    return run.labels.filter((label) => before.labels.find((l) => l.name === label.name)?.value !== label.value)
      .map((label) => label.name)
  })
  const flips = keys.map(({ lane, key }): Flip => {
    const marks: Array<string> = []
    const seen: Array<string | null> = []
    const changedAt: Array<number> = []
    let last: string | undefined
    for (const run of runs) {
      const result = resultOf(run, lane, caseId)
      const judged = result !== undefined && result.outcome !== "error"
      const failed = judged ? failedChecks(result).find((c) => checkKey(c) === key) : undefined
      const mark = !judged ? "—" : failed === undefined ? "✓" : "✗"
      marks.push(mark)
      seen.push(failed?.seen ?? null)
      if (judged) {
        if (last !== undefined && last !== mark) changedAt.push(run.id)
        last = mark
      }
    }
    return { lane, key, marks, changedAt, seen }
  })
  return { runs: runs.map((r) => r.id), hidden: ran.length - runs.length, verdicts, changed, flips }
}
