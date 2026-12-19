/**
 * A run's report under the pack's report facts: the failure type its sides
 * make, a testcase's class off its ref, how a failed check names what the
 * backend said, the log's name, the run properties it adds, what a quick
 * run's cells state, how an absent universe is said, and the links to the
 * triage site, none where no site is stated.
 */
import type { Verification } from "@sip/contracts"
import * as Effect from "effect/Effect"
import { describe, expect, it } from "vitest"
import { junitXml } from "../src/junit.js"
import { lines, type ReportPack, summaryLinesOf } from "../src/report.js"
import type * as Results from "@sip/store/campaign-results"
import { notPorted } from "../src/universe.js"

interface Run extends Results.CampaignRun {
  readonly target: string
}

const PACK: ReportPack<Run> = {
  failureType: (sides) => (sides.includes("left") ? "left-side" : "other-side"),
  classOf: (ref) => `suite.${ref.split("/")[0]}`,
  runClass: "suite.run",
  said: "backend",
  log: "backend log",
  properties: (run) => [["target", run.target], ["absent", null]],
  universe: {
    where: Effect.succeed("/u"),
    refs: () => Effect.succeed(undefined),
    absent: (where) => `no universe in ${where}`,
    looked: "its index"
  },
  quickNotes: ["deep pass: not run (--quick)"]
}

const failed = {
  name: "call",
  source: "interpreter",
  answer: "fail",
  detail: { anchor: "B1 INVITE", field: "ruri", expected: "sip:a@h", seen: "sip:b@h", said: "ruri = sip:a@h", side: "left" }
} as const satisfies Verification.Verification

const result = (caseId: string, rest: Partial<Results.Result>): Results.Result => ({
  caseId,
  cell: "c1",
  log: { missing: "store down" },
  passed: false,
  skipped: null,
  verdict: "fail",
  errorKind: null,
  errorRule: null,
  errorDetail: null,
  checks: [],
  verifications: [failed],
  ...rest
})

const RUN: Run = {
  id: 3,
  capture: "camp",
  env: "e1",
  branch: null,
  seed: null,
  target: "backend:v2",
  dir: "/runs/3",
  scope: null,
  selection: null,
  startedAt: "2026-11-01T00:00:00.000Z",
  finishedAt: null,
  lanes: [{
    runId: 9,
    lane: "sim",
    status: "error",
    detail: "the lane stood no SUT",
    bundlePath: "/s/run9",
    components: [],
    results: [result("family/one [a]", {})]
  }]
}

describe("a run's console report under its pack", () => {
  it("types a failure, names its log and a quick run's notes, and says the universe absent as the pack words it", () => {
    expect(lines(PACK, RUN, true, "/u")).toEqual([
      "FAIL  sim family/one [a] [left-side]  /s/run9/c1",
      "        [left] call: expected sip:a@h, seen sip:b@h",
      "        backend log missing: store down",
      "        deep pass: not run (--quick)",
      "ERROR sim run: the lane stood no SUT",
      "sim: 0 passed, 1 failed, 0 errored, not ported unknown: no universe in /u"
    ])
  })

  it("counts each stated difference by the cells showing it, passing or not, after the lane's counts", () => {
    const stated = (difference: string) =>
      ({ name: "call", source: "interpreter", answer: "fail", stated: true, message: `x (stated: ${difference})`, detail: { anchor: "x", field: "*", difference, reason: "r" } }) as const
    const lane = {
      ...RUN.lanes[0]!,
      status: "ok" as const,
      results: [
        result("family/one [a]", {
          cell: "c1",
          passed: true,
          verdict: "failed",
          verifications: [{ name: "call", source: "interpreter", answer: "pass" }, stated("teardown-cross"), stated("teardown-cross")]
        }),
        result("family/two [a]", { cell: "c2", verdict: "failed", verifications: [failed, stated("unjudged-header"), stated("teardown-cross")] })
      ]
    }
    expect(lines(PACK, { ...RUN, lanes: [lane] }, false, undefined, false).slice(-2)).toEqual([
      "sim: 1 passed (1 with stated differences), 1 failed, 0 errored",
      "sim: stated differences, by the cells showing each: teardown-cross 2, unjudged-header 1"
    ])
  })

  it("counts the refs of a universe no case file ports, sorted", () => {
    expect(notPorted(["b", "a", "c"], ["c"])).toEqual(["a", "b"])
  })

  it("links the run on the site stated, and prints no link where none is stated", () => {
    expect(summaryLinesOf("http://site", "camp", 3)).toEqual(["summary: http://site/campaign/camp?run=3"])
    expect(summaryLinesOf(undefined, "camp", 3)).toEqual([])
  })
})

describe("a run's JUnit report under its pack", () => {
  const xml = junitXml(PACK, RUN, { verb: "rig run", site: "http://site" })

  it("classes a case off its ref and a lane's unreached run by the pack's run class", () => {
    expect(xml).toContain(`<testcase classname="suite.family" name="family/one [a]">`)
    expect(xml).toContain(`<testcase classname="suite.run" name="sim run">`)
  })

  it("states what the backend said under the pack's label and the log missing under its name", () => {
    expect(xml).toContain("      backend   ruri = sip:a@h")
    expect(xml).toContain("backend log missing: store down")
    expect(xml).toContain(`<failure type="left-side"`)
  })

  it("links a failure to its case on the site stated, and to no site where none is stated", () => {
    expect(xml).toContain("delta:  http://site/campaign/camp?run=3&amp;lane=sim&amp;case=family%2Fone%20%5Ba%5D")
    const unlinked = junitXml(PACK, RUN, { verb: "rig run", site: undefined })
    expect(unlinked).not.toContain("delta:")
    expect(unlinked).toContain("bundle: /s/run9/c1")
  })

  it("passes a case whose one line other than its passing call is a check its lane does not make", () => {
    const unchecked = result("family/two [b]", {
      passed: true,
      verdict: "pass",
      verifications: [
        { name: "call", source: "interpreter", answer: "pass" },
        { name: "records", source: "lane", answer: "not-checked", message: "no record source here" }
      ]
    })
    const lane = { ...RUN.lanes[0]!, status: "done", detail: null, results: [unchecked] }
    const passing = junitXml(PACK, { ...RUN, lanes: [lane] }, { verb: "rig run", site: "http://site" })
    const at = passing.indexOf(`<testcase classname="suite.family" name="family/two [b]">`)
    expect(at).toBeGreaterThanOrEqual(0)
    const testcase = passing.slice(at, passing.indexOf("</testcase>", at))
    expect(testcase).toContain("<system-out>")
    expect(testcase).not.toMatch(/<failure|<error|<skipped/)
  })

  it("names the run by the pack's verb, and adds the pack's run properties after the seed, leaving a null one out", () => {
    expect(xml).toContain(`<property name="rig-run" value="${RUN.id}"/>`)
    expect(xml).toContain(`<property name="target" value="backend:v2"/>`)
    expect(xml).not.toContain(`name="absent"`)
  })
})
