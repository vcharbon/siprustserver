/**
 * One cell, end to end against stub binaries: either shape lands in the run
 * directory it is handed, and its summary is the verdict a reader is told.
 */
import { Campaign, E2e } from "@sip/contracts"
import { Reclassifier } from "@sip/pipeline"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { type CellRun, runCell } from "../src/cells.js"
import {
  caseNamed,
  pivotDocument,
  rig,
  runDir,
  stubTests,
  type RigOptions
} from "./harness.js"

const CASE = pivotDocument("transparent-defect.v3.json")

const dirs: Array<string> = []
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true })
})

const replayCell = (over: Partial<Campaign.PivotReplayCell> = {}): Campaign.PivotReplayCell => ({
  kind: "pivot-replay",
  case: CASE,
  lane: "stub-lane",
  ...over
})


interface Options {
  readonly tests?: ReturnType<typeof stubTests>
  readonly rig?: RigOptions
}

/** Every cell of `list`, one after the other, into one fresh run directory. */
const cells = async (
  list: ReadonlyArray<Campaign.CampaignCell>,
  options: Options = {}
): Promise<{ readonly dir: string; readonly runs: ReadonlyArray<CellRun> }> => {
  const dir = runDir("cells")
  dirs.push(dir)
  const context = { runDir: dir, tests: options.tests ?? stubTests(0, true), mode: "record" as const }
  const runs = await Effect.runPromise(
    Effect.forEach(list, (cell) => runCell(cell, context)).pipe(Effect.provide(rig(options.rig ?? {})))
  )
  return { dir, runs }
}

/** One cell into a fresh run directory: its summary, its detail and where it ran. */
const one = async (
  cell: Campaign.CampaignCell,
  options: Options = {}
): Promise<{ readonly dir: string; readonly cell: E2e.CellSummary; readonly detail: string }> => {
  const { dir, runs } = await cells([cell], options)
  return { dir, cell: runs[0]!.summary, detail: runs[0]!.detail }
}

describe("a red cell", () => {

  it("is red where the run panicked, whatever verdict it left", async () => {
    const cases = runDir("cases")
    dirs.push(cases)
    const { dir, cell } = await one(replayCell({ case: caseNamed(cases, "panics.v3.json") }))
    const verdict = JSON.parse(fs.readFileSync(path.join(dir, cell.dir, "verdict.json"), "utf8"))
    expect(verdict.status).toBe("ok")
    expect(cell.passed).toBe(false)
    expect(cell.error).toBeUndefined()
  })

  it("reads interrupted where its interpreter was told to hang up", async () => {
    const cases = runDir("cases")
    dirs.push(cases)
    const { dir, runs } = await cells([replayCell({ case: caseNamed(cases, "stopped.v3.json") })])
    const cell = runs[0]!.summary
    expect(runs[0]!.stopped).toBe(true)
    const said = "interrupted: stopped: told to hang up; no call left open"
    expect(cell).toMatchObject({ passed: false, error: said })
    expect(fs.readFileSync(path.join(dir, cell.dir, "error.txt"), "utf8").split("\n")[0]).toBe(said)
  })

  it("is not passed where its lane still waits on one of its lines, whatever verdict it left", async () => {
    const cases = runDir("cases")
    dirs.push(cases)
    const { dir, cell, detail } = await one(replayCell({ case: caseNamed(cases, "pending-line.v3.json") }))
    const verdict = JSON.parse(fs.readFileSync(path.join(dir, cell.dir, "verdict.json"), "utf8"))
    expect(verdict.status).toBe("ok")
    expect(cell.passed).toBe(false)
    expect(cell.pending).toEqual(["cleanup"])
    expect(cell.error).toBeUndefined()
    expect(detail).toContain("still verifying: cleanup pending")
  })
})

describe("the post-run RFC audit", () => {
  const audited = async (name: string) => {
    const cases = runDir("cases")
    dirs.push(cases)
    return one(replayCell({ case: caseNamed(cases, `${name}.v3.json`) }))
  }

  it("passes a cell whose only finding is a scripted party's the reference does not show, marked as a source fault", async () => {
    const { cell, detail } = await audited("rfc-source-fault")
    expect(cell.passed).toBe(true)
    expect(cell.sourceFault).toBe(true)
    expect(detail).toContain("a source fault stands as information")
    expect(detail).toContain("repeats a captured message where, in this run, the RFC no longer allows it")
    expect(detail).toContain("no-200-after-cancel [127.0.0.1:5060] by uas1")
    expect(detail).not.toContain("the RFC audit failed the cell")
  })

  it("never lets a source fault hide the SUT's own failure: the cell fails and the detail names both", async () => {
    const { cell, detail } = await audited("rfc-source-fault-beside-a-failure")
    expect(cell.passed).toBe(false)
    expect(cell.sourceFault).toBe(true)
    expect(detail).toContain("the run failed")
    expect(detail).toContain("beside it, a source fault")
    expect(detail).toContain("no-200-after-cancel [127.0.0.1:5060] by uas1")
  })

  it("fails the SUT's own finding as the RFC audit's", async () => {
    const { cell, detail } = await audited("rfc-sut-charged")
    expect(cell.passed).toBe(false)
    expect(detail).toContain("the RFC audit failed the cell")
    expect(detail).toContain("cseq-in-dialog-order")
  })
})

describe("the post-run escape hatch", () => {

  it("names the lines it restated as the cell landed, not one its batch's end still answers", async () => {
    const cases = runDir("cases")
    dirs.push(cases)
    const { cell } = await one(replayCell({ case: caseNamed(cases, "fails-pending-line.v3.json") }), {
      rig: { reclassifier: Reclassifier.layerWith(() => Effect.succeed({ passed: true, reason: "rule-a — ok with accepted delta" })) }
    })
    expect(cell.restated).toBe("rule-a — ok with accepted delta")
    expect(cell.restatedLines).toEqual(["call"])
    expect(cell.pending).toEqual(["cleanup"])
    expect(cell.passed).toBe(false)
  })

  it("never restates a panicked run as passed", async () => {
    const cases = runDir("cases")
    dirs.push(cases)
    const { cell } = await one(replayCell({ case: caseNamed(cases, "panics.v3.json") }), {
      rig: { reclassifier: Reclassifier.layerWith(() => Effect.succeed({ passed: true, reason: "restated" })) }
    })
    expect(cell.passed).toBe(false)
    expect(cell.restated).toBeUndefined()
  })
})
