/**
 * A campaign page's landing, replays and grid page as pure reads of stored
 * runs: the newest replay of a cell stands, the grid holds one code per case
 * and lane run, a streak and a compared run read brief, and a landing keys
 * each line once, its bytes growing with its cases alone.
 */
import { CampaignResults as Results } from "@sip/store"
import type { Verification } from "@sip/contracts"
import { describe, expect, it } from "vitest"
import { CampaignLanding } from "../src/campaign-landing.ts"
import type { CampaignRuns } from "../src/campaign-runs.ts"

const FACTS = { sides: ["sut"], saidLabel: "said", saidLog: "said-log", familyOf: (ref: string) => ref.split("/")[0]! }


const line = (answer: Verification.Answer, name: string): Verification.Verification => ({
  name,
  source: "interpreter",
  answer,
  message: `${name} said ${answer}`,
  detail: answer === "fail" ? { expected: "200", seen: "486", side: "sut" } : { step: name }
})

const result = (caseId: string, failing: boolean, skipped: string | null = null): Results.Result => ({
  caseId,
  cell: skipped === null ? caseId : null,
  log: null,
  passed: !failing,
  skipped,
  verdict: failing ? "failed" : "ok",
  errorKind: failing ? "failed" : null,
  errorRule: null,
  errorDetail: null,
  checks: [],
  verifications: skipped === null ? [line("pass", "call"), line(failing ? "fail" : "pass", "cleanup")] : []
})

const run = (id: number, results: ReadonlyArray<Results.Result>, scope: string | null = null): CampaignRuns.Run => ({
  id,
  capture: "campaign",
  env: null,
  branch: null,
  seed: null,
  dir: `/runs/${id}`,
  scope,
  selection: null,
  startedAt: "2026-10-01T02:00:00.000Z",
  finishedAt: null,
  labels: [],
  about: {},
  lanes: ["lane-x", "lane-y"].map((lane, at) => ({
    runId: id * 10 + at,
    lane,
    status: "done",
    detail: null,
    bundlePath: `/w/run${id * 10 + at}`,
    components: [],
    results
  }))
})

const headerOf = (r: CampaignRuns.Run): CampaignRuns.Header => ({
  ...r,
  target: {},
  lanes: r.lanes.map((lane) => ({ ...lane, results: lane.results.length }))
})

const outcomesOf = (runs: ReadonlyArray<CampaignRuns.Run>) =>
  runs.flatMap((r) =>
    r.lanes.flatMap((lane) =>
      lane.results.map((res) => ({
        runId: lane.runId,
        caseId: res.caseId,
        skipped: res.skipped,
        status: Results.statusOf(res),
        outcome: Results.outcomeOf(res)
      }))
    )
  )


describe("a campaign landing", () => {
  it("stands each cell's newest replay, a cell a partial run skipped never among them", () => {
    const older = run(5, [result("fam-a/one", true), result("fam-a/two", false)], "fam-a/**")
    const newer = run(6, [result("fam-a/one", false), result("fam-a/two", false, Results.NOT_PORTED)], "fam-a/one")
    const replays = CampaignLanding.replaysOf([newer, older].map(headerOf), outcomesOf([older, newer]))
    expect(replays.map((r) => [r.lane, r.caseId, r.run, r.outcome])).toEqual([
      ["lane-x", "fam-a/one", 6, "pass"],
      ["lane-x", "fam-a/two", 5, "pass"],
      ["lane-y", "fam-a/one", 6, "pass"],
      ["lane-y", "fam-a/two", 5, "pass"]
    ])
  })

  it("answers a grid page as one code per case, oldest run first, a case its lane did not run a dash", () => {
    const runs = [run(2, [result("fam-a/one", true), result("fam-b/two", false)]), run(1, [result("fam-a/one", false)])]
    const grid = CampaignLanding.gridOf(FACTS, runs.map(headerOf), outcomesOf(runs), runs, 1, undefined)
    expect([grid.runs, grid.earlier, grid.lanes, grid.cases.map((c) => c.caseId)]).toEqual([
      [1, 2],
      1,
      ["lane-x", "lane-y"],
      ["fam-a/one", "fam-b/two"]
    ])
    expect(grid.cells.map((cell) => `${cell.run}:${cell.lane}:${cell.outcomes}`)).toEqual([
      "1:lane-x:p-",
      "1:lane-y:p-",
      "2:lane-x:fp",
      "2:lane-y:fp"
    ])
  })

  it("codes a pass with stated differences apart from a plain pass", () => {
    const plain = result("fam-a/one", false)
    const stated: Results.Result = {
      ...result("fam-b/two", false),
      verifications: [line("pass", "call"), { ...line("fail", "cleanup"), stated: true }]
    }
    const runs = [run(1, [plain, stated])]
    const outcomes = outcomesOf(runs)
    expect(outcomes.map((cell) => [cell.caseId, cell.status, cell.outcome])).toContainEqual([
      "fam-b/two",
      "pass, with stated differences",
      "pass"
    ])
    const grid = CampaignLanding.gridOf(FACTS, runs.map(headerOf), outcomes, runs, null, undefined)
    expect(grid.cells.map((cell) => `${cell.run}:${cell.lane}:${cell.outcomes}`)).toEqual(["1:lane-x:ps", "1:lane-y:ps"])
  })
})
