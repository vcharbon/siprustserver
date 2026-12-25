/**
 * `readFlowsFile` on a flows document longer than the process can hold as one
 * string (V8 refuses one above 512 MiB): the reader runs in its own process
 * under `string-cap.mjs`, the cap scaled down to 1 MiB, over a document twice
 * that, and still answers the document. A reader that decodes or parses the
 * file whole throws there.
 */
import type { Flows } from "@sip/contracts"
import { spawnSync } from "node:child_process"
import { Buffer } from "node:buffer"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { pathToFileURL } from "node:url"
import { afterEach, describe, expect, it } from "vitest"
import { cancelRaceFlows } from "./fixtures.js"

const MiB = 1 << 20
const PACKAGE = path.resolve(import.meta.dirname, "..")
const TSX = path.join(PACKAGE, "node_modules", ".bin", "tsx")
const READER = path.join(import.meta.dirname, "read-flows.ts")

/** The process environment with the string cap scaled down to `cap` bytes. */
const capped = (cap: number): NodeJS.ProcessEnv => {
  const preload = pathToFileURL(path.join(import.meta.dirname, "string-cap.mjs")).href
  return {
    ...process.env,
    STRING_CAP_BYTES: String(cap),
    NODE_OPTIONS: `${process.env.NODE_OPTIONS ?? ""} --import ${preload}`.trim()
  }
}

const LEGS_AT = "\u0000legs"

/**
 * `flows` as text, whitespace after its first leg's separator placing the next
 * leg's first byte `lead` bytes before the file offset `boundary`: the same
 * value, padded to straddle a read boundary with a leg.
 */
const straddling = (flows: Flows.FlowsDoc, boundary: number, lead: number): string => {
  const legs = flows.legs.map((leg) => JSON.stringify(leg))
  const [head, tail] = JSON.stringify({ ...flows, legs: LEGS_AT }).split(JSON.stringify(LEGS_AT))
  const before = `${head}[${legs[0]},`
  const pad = " ".repeat(boundary - lead - Buffer.byteLength(before))
  return `${before}${pad}${legs.slice(1).join(",")}]${tail}`
}

const dirs: Array<string> = []
afterEach(() => {
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true })
})

describe("readFlowsFile under a string cap", () => {
  /**
   * The second leg straddles the 2 MiB offset because `flows-segments.ts`
   * reads in chunks of its private `CHUNK`, 1 MiB: a change of that size moves
   * no leg onto a read boundary, and the test then proves the cap alone.
   */
  it("reads a document twice the cap, a leg straddling a read boundary, as the document", () => {
    const flows = cancelRaceFlows()
    const text = straddling(flows, 2 * MiB, 64)
    expect(Buffer.byteLength(text)).toBeGreaterThan(2 * MiB)
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "flows-file-"))
    dirs.push(dir)
    const file = path.join(dir, "flows.json")
    fs.writeFileSync(file, text)

    const done = spawnSync(TSX, [READER, file], { cwd: PACKAGE, encoding: "utf8", env: capped(MiB) })

    expect(done.status, done.stderr).toBe(0)
    expect(JSON.parse(done.stdout)).toEqual(JSON.parse(JSON.stringify(flows)))
  })
})
