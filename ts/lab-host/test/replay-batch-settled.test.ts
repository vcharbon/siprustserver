/**
 * The batch process saying a cell settled: its `settled` line tells the cell's
 * run its `onSettled` once, before the cell line resolves the run with the
 * verdict that line carries; a run given no `onSettled`, and a `settled` line
 * that does not decode, tell nobody and leave the run to its cell line. The
 * stand-in batch process writes, per cell, a `settled` line (a malformed one
 * for a spec naming `malformed`), then its cell line once the harness wrote
 * `go` on its stdin.
 */
import * as Effect from "effect/Effect"
import { spawn } from "node:child_process"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import { attach } from "../src/replay-batch.js"

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "replay-batch-settled-"))
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }))

const STAND_IN = `
const rl = require("node:readline").createInterface({ input: process.stdin })
console.log(JSON.stringify({ ready: {} }))
let spec
rl.on("line", (line) => {
  if (line === "{\\"go\\":1}") {
    console.log(JSON.stringify({ cell: { spec, exit: 1, summary: "failed in its window" } }))
    return
  }
  spec = line
  const settled = spec.includes("malformed") ? { spec: 4 } : { spec }
  console.log(JSON.stringify({ settled }))
})
rl.on("close", () => console.log(JSON.stringify({ end: { dirty: null } })))
`

/** The stand-in attached and ready, and what writes `go` on its stdin. */
const standIn = async () => {
  const script = path.join(dir, "batch.cjs")
  fs.writeFileSync(script, STAND_IN)
  const child = spawn(process.execPath, [script], { stdio: ["pipe", "pipe", "pipe"] })
  const attached = attach(child, "lane-x", { readyWithin: 300_000, endWithin: 300_000, servedLine: () => "" })
  await Effect.runPromise(attached.ready)
  return { host: attached.host, go: () => void child.stdin.write(`{"go":1}\n`) }
}

describe("a settled line of the batch process", () => {
  it("tells the cell's run once, before its cell line resolves it with that line's verdict", async () => {
    const { host, go } = await standIn()
    const told: Array<string> = []
    let resolved = false
    const ran = Effect.runPromise(host.run("/cells/a.json", undefined, () => {
      told.push(resolved ? "after" : "before")
      go()
    })).then((report) => {
      resolved = true
      return report
    })
    const report = await ran
    expect(told).toEqual(["before"])
    expect([report.exitCode, report.stdout]).toEqual([1, "failed in its window"])
    await Effect.runPromise(host.end)
  })

  it("that does not decode tells nobody, the run resolved by its cell line", async () => {
    const { host, go } = await standIn()
    const told: Array<string> = []
    const ran = Effect.runPromise(host.run("/cells/malformed.json", undefined, () => void told.push("told")))
    setTimeout(go, 200)
    const report = await ran
    expect(told).toEqual([])
    expect(report.exitCode).toBe(1)
    await Effect.runPromise(host.end)
  })
})
