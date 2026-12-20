/**
 * A scope's records joined and judged, its collectors and judges run as real
 * executables and modules: a collector's 1000 records joined to the cells
 * whose Call-ID they carry, written in each cell's directory; a record two
 * cells' keys hold reaching the judge as ambiguous; a module judge and an
 * executable judge answering the same lines on the same input; a later
 * collector reading the keys and records an earlier one added; exports naming
 * a cell by its directory read as that cell, an unreadable line skipped and
 * its name `not checkable` where it was; a judge that fails in any way (exits
 * non-zero, returns no lines, dies, rejects, answers what is not its, times
 * out), a collector whose open or collect failed, its judge not run over its
 * cells (those of its other instances judged), and a verification nobody
 * answered, `not checkable` (the judge's own informative line answers it);
 * an executable
 * judge's lines read on its stdout and in its `lines.jsonl`.
 */
import * as Effect from "effect/Effect"
import * as Result from "effect/Result"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import type * as Cell from "../src/cell.js"
import * as CollectorPlan from "../src/collector-plan.js"
import * as CollectorRun from "../src/collector-run.js"
import * as JudgePlan from "../src/judge-plan.js"
import * as RigPath from "../src/rig-path.js"
import { cellOf, memoryLocker } from "./collectors.js"
import { laneOf } from "./operations.js"
import { type Entry, run, tree } from "./tree.js"

const made: Array<string> = []

afterEach(() => {
  for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true })
})

const LANE = laneOf("lane-a", {})

const node = (body: string): Entry => ({
  text: `#!/usr/bin/env node\nconst fs = require("node:fs")\nconst ctx = JSON.parse(fs.readFileSync(process.env.SIPRIG_CONTEXT, "utf8"))\n${body}\n`,
  executable: true
})

/** The files of a batch collector `name`: its manifest (`extra` lines before `[run]`) and its collect. */
const collector = (name: string, collect: Entry, extra = ""): Record<string, Entry> => ({
  [`collectors/${name}/collector.toml`]: `schema = "collector.v1"\nname = "${name}"\nscope = "batch"\n${extra}\n[run]\ncollect = "./collect"\n`,
  [`collectors/${name}/collect`]: collect
})

/** The files of an executable judge `name`. */
const executableJudge = (name: string, body: Entry): Record<string, Entry> => ({
  [`judges/${name}/judge.toml`]: `schema = "judge.v1"\nname = "${name}"\nrun = "./judge"\n`,
  [`judges/${name}/judge`]: body
})



/** The rig path of `files`, loaded; its root. */
const loaded = async (files: Readonly<Record<string, Entry>>) => {
  const root = tree(files)
  made.push(root)
  const read = await run(RigPath.load({ workspace: root }))
  if (!Result.isSuccess(read)) throw new Error(`the path does not load: ${String(read.failure)}`)
  return { root, rig: read.success }
}

/** The cells `ids` of {@link LANE}, their directories under `root`'s `cells/` named as `dirs` says, `edit` applied to each. */
const cellsOf = (
  root: string,
  ids: ReadonlyArray<string>,
  edit: (cell: Cell.Cell) => Cell.Cell = (cell) => cell,
  dirs: Readonly<Record<string, string>> = {}
): ReadonlyArray<Cell.Cell> => ids.map((id) => edit(cellOf(id, LANE.id, path.join(root, "cells", dirs[id] ?? id))))

/** The batch's collectors `rig` plans on {@link LANE} under `root`, collected over `cells` and `undescribed`, the batch's export judges with them where `exports` says. */
const collectBatch = async (
  rig: RigPath.RigPath,
  root: string,
  cells: ReadonlyArray<Cell.Cell>,
  exports = false,
  undescribed: ReadonlyArray<CollectorRun.Unread> = []
) => {
  const holder = path.join(root, "batch")
  const instances = CollectorPlan.batchPlanOf(rig, LANE, path.join(holder, "collectors"), holder)
  const said: Array<string> = []
  const options: CollectorRun.Options = {
    sink: (event) => Effect.sync(() => void said.push(`${event.phase} ${event.collector}${event.message === undefined ? "" : `: ${event.message}`}`)),
    locker: memoryLocker(),
    ...(exports ? { exportJudges: JudgePlan.exportJudgesOn(rig, LANE, holder) } : {})
  }
  const collected = await Effect.runPromise(Effect.scoped(Effect.flatMap(CollectorRun.opened(instances, options), (opened) => opened.collect({ cells, unread: undescribed, failed: [] }))))
  return { collected, said, holder }
}


const linesOf = (file: string): ReadonlyArray<unknown> =>
  fs.readFileSync(file, "utf8").split("\n").filter((line) => line !== "").map((line) => JSON.parse(line))

const byLabel = (collected: ReadonlyArray<CollectorRun.Collected>, label: string): CollectorRun.Collected => {
  const found = collected.find((one) => one.label === label)
  if (found === undefined) throw new Error(`no ${label} among ${collected.map((one) => one.label).join(", ")}`)
  return found
}

/** Per cell id, then for the scope, the verification lines `one` answered. */
const verdictsOf = (one: CollectorRun.Collected) => ({
  cells: Object.fromEntries([...one.cells].map(([id, answers]) => [id, answers.verifications])),
  scope: one.scope.verifications
})




/** Writes `lines` as the export `name` of the directory `dir`, `raw` text lines after them. */
const writeExport = (dir: string, name: string, lines: ReadonlyArray<object>, raw: ReadonlyArray<string> = []) => {
  fs.mkdirSync(path.join(dir, "exports"), { recursive: true })
  fs.writeFileSync(path.join(dir, "exports", `${name}.jsonl`), [...lines.map((line) => JSON.stringify(line)), ...raw].map((line) => `${line}\n`).join(""))
}

describe("a scope's join", () => {

  it("hands the judge a record two cells' keys hold as ambiguous, joined to neither cell", async () => {
    const { root, rig } = await loaded({
      ...collector("shared", node(`console.log(JSON.stringify({ record: { n: 1 }, key: "shared@test" }))`), `judge = "peek"\n[join]\nkey = "call_id"`),
      ...executableJudge("peek", node(`
fs.copyFileSync(process.env.SIPRIG_CONTEXT, "../../peek-context.json")
fs.copyFileSync(ctx.judging.ambiguous, "../../peek-ambiguous.jsonl")
`))
    })
    const cells = cellsOf(root, ["c1", "c2"], (cell) => ({ ...cell, keys: { ...cell.keys, call_id: [`${cell.id}@test`, "shared@test"] } }))
    await collectBatch(rig, root, cells)
    const context = JSON.parse(fs.readFileSync(path.join(root, "peek-context.json"), "utf8"))
    expect(linesOf(path.join(root, "peek-ambiguous.jsonl"))).toEqual([{ record: { n: 1 }, key: "shared@test", cells: ["c1", "c2"] }])
    expect(context.judging.name).toBe("shared")
    expect(context.cells.map((cell: Cell.Cell) => [cell.id, linesOf(cell.records.shared!)])).toEqual([["c1", []], ["c2", []]])
  })
})

describe("a scope's input not handed whole", () => {
  /** A collector `checks` answering `checks` pass on every cell and the scope. */
  const passingChecks = collector(
    "checks",
    node(`for (const cell of ctx.cells) console.log(JSON.stringify({ verification: "checks", cell: cell.id, answer: "pass" }))
console.log(JSON.stringify({ verification: "checks", answer: "pass" }))`),
    `answers = ["checks"]`
  )

  const notCheckable = (why: string, source = "checks", name = source) =>
    [expect.objectContaining({ name, source, answer: "not-checkable", message: expect.stringContaining(why) })]

  it("leaves a collector's pass not checkable on a cell whose export lost a line, and on the scope", async () => {
    const { root, rig } = await loaded(passingChecks)
    writeExport(path.join(root, "cells", "c1"), "aux", [], ["not json"])
    const { collected } = await collectBatch(rig, root, cellsOf(root, ["c1", "c2"]))
    expect(verdictsOf(byLabel(collected, "checks"))).toEqual({
      cells: { c1: notCheckable("exports/aux.jsonl line 1"), c2: [{ name: "checks", source: "checks", answer: "pass" }] },
      scope: notCheckable("exports/aux.jsonl line 1")
    })
  })

})

describe("a verification nobody could answer", () => {
  it("is not checkable on every cell and the scope where the judge fails, quoting why", async () => {
    const { root, rig } = await loaded({
      ...collector("broken", node(`console.log(JSON.stringify({ record: { n: 1 }, key: "c1@test" }))`), `judge = "crashes"\nanswers = ["sums"]\n[join]\nkey = "call_id"`),
      ...executableJudge("crashes", node(`console.error("the sums do not add up"); process.exit(4)`))
    })
    const { collected } = await collectBatch(rig, root, cellsOf(root, ["c1", "c2"]))
    const judged = verdictsOf(byLabel(collected, "judge crashes of broken"))
    expect(judged.scope).toEqual([
      expect.objectContaining({ name: "sums", source: "crashes", answer: "not-checkable", message: expect.stringContaining("judge exited 4") })
    ])
    expect(Object.keys(judged.cells)).toEqual(["c1", "c2"])
    expect(judged.cells.c2).toEqual(judged.scope)
  })



  it("is not checkable for each cell a collector's manifest names it on and nobody answered it, the cell's own lines counted", async () => {
    const { root, rig } = await loaded(collector("silent", node(""), `answers = ["quiet"]`))
    const cells = cellsOf(root, ["c1", "c2"], (cell) =>
      cell.id === "c2" ? { ...cell, verifications: [{ name: "quiet", source: "interpreter", answer: "pass" }] } : cell
    )
    const { collected } = await collectBatch(rig, root, cells)
    expect(verdictsOf(byLabel(collected, "silent")).cells).toEqual({
      c1: [{ name: "quiet", source: "silent", answer: "not-checkable", message: "nobody answered quiet for the cell c1" }],
      c2: []
    })
  })
})
