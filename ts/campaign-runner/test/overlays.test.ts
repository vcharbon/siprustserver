/**
 * A run's partial overlays: the file a run's directory holds for a cell on a
 * lane is read as a partial run overlay, none where it holds none, a file
 * that is no partial overlay refused naming it; merged over a compiled
 * overlay, objects merge member by member and any other value replaces.
 */
import { NodeServices } from "@effect/platform-node"
import * as Effect from "effect/Effect"
import * as Result from "effect/Result"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import { mergedOf, partialOf } from "../src/overlays.js"

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "runner-overlays-"))
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }))

/** `text` written as the partial overlay of the cell `id` on `lane`. */
const written = (lane: string, id: string, text: string) => {
  fs.mkdirSync(path.join(dir, lane), { recursive: true })
  fs.writeFileSync(path.join(dir, lane, `${id}.json`), text)
}

/** What `partialOf` reads for the cell `id` on `lane` under `under`: its overlay, or its refusal's message. */
const read = (under: string | undefined, lane: string, id: string) =>
  Effect.runPromise(Effect.result(partialOf(under, lane, { id })).pipe(Effect.provide(NodeServices.layer))).then((result) =>
    Result.isFailure(result) ? { refused: result.failure.message } : { partial: result.success }
  )

const DIAL = { call_headers: { c1: { "X-Example": "first" } } }

describe("a cell's partial overlay", () => {
  it("is the file the run's directory holds for the cell on the lane", async () => {
    written("edge", "a", JSON.stringify(DIAL))
    expect(await read(dir, "edge", "a")).toEqual({ partial: DIAL })
  })

  it("is none where the run names no directory, or its directory holds none for the cell on that lane", async () => {
    written("edge", "b", JSON.stringify(DIAL))
    expect(await read(undefined, "edge", "b")).toEqual({ partial: undefined })
    expect(await read(dir, "sim", "b")).toEqual({ partial: undefined })
    expect(await read(dir, "edge", "c")).toEqual({ partial: undefined })
  })

  it("is refused, naming its file, where it is no JSON object or states what no run overlay states", async () => {
    const file = (id: string) => path.join(dir, "edge", `${id}.json`)
    written("edge", "text", "call_headers")
    written("edge", "list", "[]")
    written("edge", "misnamed", JSON.stringify({ call_header: DIAL.call_headers }))
    written("edge", "flat", JSON.stringify({ call_headers: { c1: "X-Example: first" } }))
    expect(await read(dir, "edge", "text")).toEqual({ refused: `the partial overlay ${file("text")}: not JSON` })
    expect(await read(dir, "edge", "list")).toEqual({ refused: `the partial overlay ${file("list")}: not a JSON object` })
    for (const id of ["misnamed", "flat"]) {
      const { refused } = await read(dir, "edge", id)
      expect(refused).toMatch(new RegExp(`^the partial overlay ${file(id).replace(/[.]/g, "\\.")}: .+`))
    }
  })
})

describe("a partial overlay merged over a compiled one", () => {
  const COMPILED = { timing_tolerance_ms: 250, endpoint_addresses: { alice: "192.0.2.1:0", bob: "192.0.2.3:5062" } }

  it("adds what the compiled one does not state, and keeps what it leaves out", () => {
    expect(mergedOf(COMPILED, DIAL)).toEqual({ ...COMPILED, ...DIAL })
  })

  it("merges an object member by member and replaces any other value", () => {
    expect(mergedOf(COMPILED, { timing_tolerance_ms: 20, endpoint_addresses: { bob: "192.0.2.4:5062" }, known_bugs: [] })).toEqual({
      timing_tolerance_ms: 20,
      endpoint_addresses: { alice: "192.0.2.1:0", bob: "192.0.2.4:5062" },
      known_bugs: []
    })
    expect(mergedOf({ call_headers: { c1: { "X-Example": "one", "X-Other": "kept" } } }, { call_headers: { c1: { "X-Example": "two" }, c2: {} } }))
      .toEqual({ call_headers: { c1: { "X-Example": "two", "X-Other": "kept" }, c2: {} } })
  })
})
