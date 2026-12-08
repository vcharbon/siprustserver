/**
 * A batch process that exits before it is ready: the readiness it fails names
 * the exit and the last line the process wrote on stderr, a line split over
 * two writes read whole, so whoever waited on it reads why the stand was
 * refused; a process that said nothing fails with its exit alone.
 */
import * as Effect from "effect/Effect"
import { spawn } from "node:child_process"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import { attach } from "../src/replay-batch.js"

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "replay-batch-ready-"))
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }))

/** The readiness error of a stand-in batch process running `body`, its readiness bounded by the package's test timeout. */
const unready = async (name: string, body: string) => {
  const script = path.join(dir, `${name}.cjs`)
  fs.writeFileSync(script, body)
  const child = spawn(process.execPath, [script], { stdio: ["pipe", "pipe", "pipe"] })
  const attached = attach(child, "lane-x", { readyWithin: 300_000, endWithin: 300_000, servedLine: () => "" })
  return String(await Effect.runPromise(Effect.flip(attached.ready)))
}

describe("a batch process that exits before it is ready", () => {
  it("fails its readiness naming its exit and the last line it wrote on stderr", async () => {
    const failed = await unready(
      "refused",
      `process.stderr.write("replay batch: starting\\n")
process.stderr.write("replay batch: refused: lane-x: the lane names ")
setTimeout(() => {
  process.stderr.write("no source\\n\\n")
  process.exit(2)
}, 20)
`
    )
    expect(failed).toContain(
      "the lane-x batch process exited 2 before it served the backend: replay batch: refused: lane-x: the lane names no source"
    )
  })

  it("fails it naming its exit alone where it wrote nothing on stderr", async () => {
    const failed = await unready("silent", `process.exit(3)\n`)
    expect(failed).toMatch(/the lane-x batch process exited 3 before it served the backend$/)
  })
})
