/**
 * A campaign landing as the summary reads it: lines read back off the line
 * table, the run read winning over the streak runs' thinner copy of it, a
 * failing check's streak dated over runs holding only the cases that failed,
 * and the replays by lane and case.
 */
import { describe, expect, it } from "vitest"
import type { CampaignCheck, CampaignKeyedResult, CampaignKeyedRun, CampaignOverview } from "../src/api.ts"
import { ALL_FILTERS, facets, NO_SELECTION } from "../src/campaign-facets.ts"
import { replaysOf, summaryOf } from "../src/campaign-landing.ts"

const PAI: CampaignCheck = { anchor: "B1 INVITE", field: "pai.uri", expected: "x", seen: "y", said: null, side: "sut" }

const keyed = (caseId: string, failing: boolean, lines: readonly number[] = []): CampaignKeyedResult => ({
  caseId,
  outcome: failing ? "failure" : "pass",
  cell: caseId,
  log: null,
  detail: null,
  status: failing ? "fail" : "pass",
  checks: failing ? [PAI] : [],
  lines
})

const run = (id: number, results: readonly CampaignKeyedResult[]): CampaignKeyedRun => ({
  id,
  env: "env-a",
  startedAt: `2026-10-${10 + id}T02:00:00.000Z`,
  finishedAt: null,
  labels: [],
  scope: null,
  selection: null,
  lanes: [{ lane: "lane-x", runId: id * 10, session: `run${id * 10}`, status: "done", detail: null, skipped: 0, excluded: [], results }]
})

const LANDING: CampaignOverview = {
  capture: "campaign",
  title: null,
  env: "env-a",
  envs: ["env-a"],
  launch: null,
  own: null,
  saidLabel: "said",
  saidLog: "log",
  sides: ["sut"],
  lanes: ["lane-x"],
  runs: [],
  run: run(4, [keyed("fam/a", true, [0, 1]), keyed("fam/b", false, [0])]),
  vs: run(3, [keyed("fam/a", true), keyed("fam/b", false)]),
  lineTable: [
    { name: "call", answer: "pass", informative: false, waived: false },
    { name: "call", answer: "fail", informative: false, waived: false }
  ],
  replays: [{ lane: "lane-x", caseId: "fam/a", run: 5, outcome: "pass", status: "pass" }],
  cases: ["fam/a", "fam/b"].map((caseId) => ({
    caseId,
    ref: caseId,
    subcase: null,
    family: "fam",
    title: null,
    description: null,
    groups: [],
    tags: [],
    links: [],
    source: null
  }))
}

describe("a campaign landing", () => {
  it("reads each result's lines back off the line table, no source, message or detail", () => {
    const view = summaryOf(LANDING, undefined)
    expect(view.runs.map((r) => r.id)).toEqual([4, 3])
    const lines = view.runs[0]!.lanes[0]!.results[0]!.lines
    expect(lines).toEqual([
      { name: "call", answer: "pass", informative: false, waived: false, source: "", message: null, detail: null },
      { name: "call", answer: "fail", informative: false, waived: false, source: "", message: null, detail: null }
    ])
  })

  it("dates a streak over the earlier runs holding only the failing cases, the runs read kept whole", () => {
    const streaks = {
      runs: [run(3, [keyed("fam/a", true)]), run(2, [keyed("fam/a", true)]), run(1, [keyed("fam/a", false)])],
      lineTable: []
    }
    const view = summaryOf(LANDING, streaks)
    expect(view.runs.map((r) => [r.id, r.lanes[0]!.results.length])).toEqual([[4, 2], [3, 2], [2, 1], [1, 1]])
    const before = facets(summaryOf(LANDING, undefined), 4, 3, ALL_FILTERS, NO_SELECTION)
    const after = facets(view, 4, 3, ALL_FILTERS, NO_SELECTION)
    expect([before.checks[0]!.since, after.checks[0]!.since]).toEqual([3, 2])
  })

  it("holds each cell's replay by lane and case", () => {
    expect(replaysOf(LANDING).get("lane-x")?.get("fam/a")?.run).toBe(5)
    expect(replaysOf(LANDING).get("lane-x")?.get("fam/b")).toBeUndefined()
  })
})
