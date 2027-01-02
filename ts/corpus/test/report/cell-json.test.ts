/** A cell as a report states it (`compare-report.ts` `cellJson`): the code it ran. */
import type { Compare } from "@sip/store"
import { expect, test } from "vitest"
import { cellJson, NO_EVIDENCE } from "../../src/report/compare-report.js"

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
