/**
 * A campaign page's reads besides one case's: its landing (the run read and
 * the run compared, with their lines keyed into one table, the full runs its
 * picker lists and the replays of the run read's cells), the runs a failing
 * check's streak is read over, and a page of the run grid. The landing grows
 * with the cases and lanes of its two runs, a grid page with those of its
 * page, the streak runs with the cases that failed a check: none with the
 * runs retained.
 *
 * A replay of a cell is a later partial run's result of it that ran; the
 * newest one stands.
 */
import { CampaignResults as Results } from "@sip/store"
import type { CampaignRuns as StoreRuns } from "@sip/store"
import type { CampaignGrid, CampaignOverview, CampaignReplay, CampaignStreaks } from "./api.ts"
import type { CampaignRuns } from "./campaign-runs.ts"
import { casesOf, describedCases, type Facts, headOf, laneHeadOf, laneOf, lineTable } from "./campaign-shape.ts"

export type Overview = typeof CampaignOverview.Type
export type Streaks = typeof CampaignStreaks.Type
export type Grid = typeof CampaignGrid.Type
export type Replay = typeof CampaignReplay.Type

/** What a landing states of the campaign and its environment, as `campaign.ts` reads them. */
export type Identity = Pick<Overview, "capture" | "title" | "env" | "envs" | "launch" | "own">

const ascending = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** `run` as a landing carries it, its lines keyed into `table`. */
const keyedOf = (table: ReturnType<typeof lineTable>, run: CampaignRuns.Run) => ({
  ...headOf(run),
  lanes: run.lanes.map((lane) => laneOf(lane, table.keyed))
})

/** A case as a landing or a grid page lists it: what only the case read shows (its description, links and source) left out. */
const listedOf = (c: Overview["cases"][number]): Overview["cases"][number] => ({ ...c, description: null, links: [], source: null })

/** Whether a result judged a call: a pass or a failure. */
const judged = (result: { readonly outcome: Results.Outcome }): boolean => result.outcome === "pass" || result.outcome === "failure"

/** A header as the picker lists it. */
export const headerOf = (header: CampaignRuns.Header): Overview["runs"][number] => ({
  ...headOf(header),
  lanes: header.lanes.map((lane) => ({ ...laneHeadOf(lane), results: lane.results }))
})

/** The lane run ids of `headers`, each with its campaign run and lane. */
const laneRunsOf = (headers: ReadonlyArray<CampaignRuns.Header>): ReadonlyMap<number, { readonly run: number; readonly lane: string }> =>
  new Map(headers.flatMap((header) => header.lanes.map((lane) => [lane.runId, { run: header.id, lane: lane.lane }] as const)))

/** Whether a cell outcome is of a cell that ran. */
const ran = (cell: StoreRuns.CellOutcome): boolean => cell.outcome !== "skipped"

/** The newest replay of each cell `partials` (headers) and their `outcomes` hold, by lane then case id. */
export const replaysOf = (
  partials: ReadonlyArray<CampaignRuns.Header>,
  outcomes: ReadonlyArray<StoreRuns.CellOutcome>
): ReadonlyArray<Replay> => {
  const laneRuns = laneRunsOf(partials)
  const newest = new Map<string, Replay>()
  for (const cell of outcomes) {
    const at = laneRuns.get(cell.runId)
    if (at === undefined || !ran(cell)) continue
    const key = `${at.lane}\u0000${cell.caseId}`
    const known = newest.get(key)
    if (known !== undefined && known.run > at.run) continue
    newest.set(key, {
      lane: at.lane,
      caseId: cell.caseId,
      run: at.run,
      outcome: cell.outcome as Replay["outcome"],
      status: cell.status
    })
  }
  return [...newest.values()].sort((a, b) => ascending(a.lane, b.lane) || ascending(a.caseId, b.caseId))
}

/**
 * The landing of `identity`: the `listed` headers, the run read and the one
 * compared, its cases those the run read ran or a tag left out, described by
 * the run read, else the run compared.
 */
export const overviewOf = (
  facts: Facts,
  identity: Identity,
  listed: ReadonlyArray<CampaignRuns.Header>,
  read: { readonly run: CampaignRuns.Run | undefined; readonly vs: CampaignRuns.Run | undefined },
  replays: ReadonlyArray<Replay>,
  base: string | undefined
): Overview => {
  const table = lineTable()
  const both = [read.run, read.vs].filter((run): run is CampaignRuns.Run => run !== undefined)
  const lanes = new Set([...listed, ...both].flatMap((run) => run.lanes.map((lane) => lane.lane)))
  return {
    ...identity,
    saidLabel: facts.saidLabel,
    saidLog: facts.saidLog,
    sides: [...facts.sides],
    lanes: [...lanes].sort(),
    runs: listed.map(headerOf),
    run: read.run === undefined ? null : keyedOf(table, read.run),
    vs: read.vs === undefined ? null : keyedOf(table, read.vs),
    lineTable: table.entries,
    replays: [...replays],
    cases: casesOf(facts, read.run === undefined ? [] : [read.run], both, base).map(listedOf)
  }
}

/**
 * The runs a streak is read over, newest first, their lines keyed into one
 * table, each holding only the results that judged a call: a streak reads a
 * cell with no such result as one that judged none.
 */
export const streaksOf = (runs: ReadonlyArray<CampaignRuns.Run>): Streaks => {
  const table = lineTable()
  return {
    runs: runs.map((run) => {
      const keyed = keyedOf(table, run)
      return { ...keyed, lanes: keyed.lanes.map((lane) => ({ ...lane, results: lane.results.filter(judged) })) }
    }),
    lineTable: table.entries
  }
}

/** The case ids `outcomes` failed a check in, each once. */
export const failingOf = (outcomes: ReadonlyArray<StoreRuns.CellOutcome>): ReadonlyArray<string> =>
  [...new Set(outcomes.filter((cell) => cell.outcome === "failure").map((cell) => cell.caseId))]

const CODE: Readonly<Record<Results.Outcome, string>> = { pass: "p", failure: "f", error: "e", skipped: "-" }

/**
 * The grid page over `headers` (any order) and their cells' `outcomes`: its
 * cases those a lane ran or a tag left out, described by `described` (newest
 * first); `earlier` where older full runs exist.
 */
export const gridOf = (
  facts: Facts,
  headers: ReadonlyArray<CampaignRuns.Header>,
  outcomes: ReadonlyArray<StoreRuns.CellOutcome>,
  described: ReadonlyArray<CampaignRuns.Run>,
  earlier: boolean,
  base: string | undefined
): Grid => {
  const laneRuns = laneRunsOf(headers)
  const listed = new Set(
    outcomes.filter((cell) => ran(cell) || (cell.skipped !== null && Results.isExcluded(cell))).map((cell) => cell.caseId)
  )
  const caseIds = [...listed].sort(ascending)
  const position = new Map(caseIds.map((caseId, at) => [caseId, at]))
  const codes = new Map<number, Array<string>>()
  for (const cell of outcomes) {
    const at = position.get(cell.caseId)
    if (at === undefined || !laneRuns.has(cell.runId)) continue
    const row = codes.get(cell.runId) ?? caseIds.map(() => CODE.skipped)
    row[at] = CODE[cell.outcome]
    codes.set(cell.runId, row)
  }
  const oldest = [...headers].sort((a, b) => a.id - b.id)
  return {
    runs: oldest.map((header) => header.id),
    earlier,
    lanes: [...new Set(headers.flatMap((header) => header.lanes.map((lane) => lane.lane)))].sort(),
    cases: describedCases(facts, caseIds, described, base).map(listedOf),
    cells: oldest.flatMap((header) =>
      header.lanes.map((lane) => ({
        run: header.id,
        lane: lane.lane,
        outcomes: (codes.get(lane.runId) ?? caseIds.map(() => CODE.skipped)).join("")
      }))
    )
  }
}

export * as CampaignLanding from "./campaign-landing.ts"
