/** What a fuzz run draws among on a lane whose file says which calls its system can pass, and how its calls reach the called party. */
import { NodeServices } from "@effect/platform-node"
import { Lane, LaneView } from "@sip/rig"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Result from "effect/Result"
import * as path from "node:path"
import { describe, expect, it } from "vitest"
import { FuzzGenerator } from "../src/fuzz-generator.ts"
import { FuzzLane } from "../src/fuzz-lane.ts"

describe("the words a run draws among", () => {
  it.each([
    ["", "end!=keepalive-unanswered"],
    ["talk=short", "end!=keepalive-unanswered,talk=short"],
    ["end!=ack-withheld", "end!=keepalive-unanswered,end!=ack-withheld"],
    ["end=keepalive-unanswered|caller-bye", "end=keepalive-unanswered|caller-bye"]
  ])("%s: what the lane leaves out stays out unless the run keeps values of the same dimension", (asked, drawn) => {
    expect(FuzzGenerator.cellsOf("end!=keepalive-unanswered", asked)).toBe(drawn)
  })
})

/** How a call is routed in the `--endpoint-config` document that a run on the lane of the file `lane` gives the generator. */
const egressOn = (lane: string) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    const file = path.resolve(import.meta.dirname, lane)
    const read = yield* Effect.fromResult(Lane.parse(file, yield* fs.readFileString(file)))
    const parts = new Map(Object.entries(read.parts ?? {}).map(([kind, name]) => [kind, { kind, name, file: `${name}.toml`, value: {} }]))
    const view = yield* Effect.fromResult(LaneView.hostedOf({ id: "lab", file, lane: read, parts, operations: new Map(), capabilities: new Set() }, "simulated"))
    const dir = yield* fs.makeTempDirectoryScoped()
    const fuzzed = yield* Effect.fromResult(FuzzLane.fuzzedOf(view))
    yield* FuzzGenerator.prepared(fuzzed, dir)
    const args = FuzzGenerator.argsOf(fuzzed, { cells: "", calls: 1, cps: 1, seed: "1", audio: false }, dir)
    return JSON.parse(yield* fs.readFileString(args[args.indexOf("--endpoint-config") + 1]!)).egress
  }).pipe(Effect.scoped, Effect.provide(NodeServices.layer), Effect.runPromise)

describe("how a drawn call reaches the called party", () => {
  it.each([
    ["pinned to it, where the rig's own system routes the calls", "../../reference-pack/lanes/reference.toml", "api-call-pin"],
    ["by the system's own routing elsewhere", "../../foreign-system-example/lanes/freeswitch.toml", "transparent"]
  ])("%s", async (_, lane, egress) => {
    expect(await egressOn(lane)).toBe(egress)
  })
})

it("a call placed again from another directory finds the addresses of its run", () => {
  const argument = FuzzGenerator.endpointsFile("runs/one")
  expect(path.isAbsolute(argument)).toBe(true)
})
