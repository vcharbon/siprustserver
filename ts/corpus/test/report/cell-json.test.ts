/** A cell, and a side of cells, as a report states them (`compare-report.ts`): the code they ran. */
import { Compare } from "@sip/store"
import { expect, test } from "vitest"
import { cellJson, NO_EVIDENCE, render, sideJson } from "../../src/report/compare-report.js"

const cell: Compare.Cell = {
  capture: "capture.pcap",
  caseId: "case1",
  runId: 5,
  lane: "fake",
  env: null,
  branch: null,
  laneHash: null,
  prepId: null,
  bundlePath: "/nowhere/run5",
  passed: true,
  verdict: "ok",
  skipped: null,
  failedStep: null,
  documentHash: null,
  mainError: null,
  deltas: null,
  code: [
    { name: "edited", sha: "aaaaaaa", dirty: true, tree: "t1" },
    { name: "clean", sha: "bbbbbbb", dirty: false, tree: "t2" },
    { name: "unrecorded", sha: "ccccccc", dirty: null, tree: null }
  ]
}

test("a cell built from an edited tree says so, and no other component does", () => {
  expect(cellJson("http://viewer", cell, NO_EVIDENCE).code).toEqual([
    { name: "edited", sha: "aaaaaaa", dirty: true },
    { name: "clean", sha: "bbbbbbb" },
    { name: "unrecorded", sha: "ccccccc" }
  ])
})

const SHA = "0123456789abcdef0123456789abcdef01234567"

test("a side names a commit run from an edited tree apart from the same commit run clean, in its JSON and its text", () => {
  const built = (dirty: boolean): Compare.Cell => ({ ...cell, code: [{ name: "app", sha: SHA, dirty, tree: null }] })
  const side = sideJson({ selector: "run5", runs: 2, cells: [built(false), built(true)], sweeps: [], elsewhere: Compare.NOWHERE_ELSE })
  expect(side.components).toEqual([{ name: "app", shas: [SHA, `${SHA}-dirty`] }])

  const unmoved = { sameDocument: 0, documentChanged: 0 }
  const only = { captures: 0, count: 0, calls: [] }
  const text = render({
    schema_version: "sip.compare/1",
    headline: "",
    code: "same",
    compared: 0,
    unexplained: 0,
    before: side,
    after: side,
    counts: Object.fromEntries(Compare.MOVE_CLASSES.map((one) => [one, unmoved])) as Compare.Comparison["counts"],
    onlyBefore: only,
    onlyAfter: only,
    calls: []
  }, 0)
  expect(text).toContain("app 0123456789, 0123456789-dirty;")
})
