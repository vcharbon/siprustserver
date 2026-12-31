/** What a fuzz run draws among on a lane whose file says which calls its system can pass, and where the generator binds the parties of its calls. */
import { NodeServices } from "@effect/platform-node"
import { Lane, LaneView } from "@sip/rig"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Result from "effect/Result"
import * as path from "node:path"
import { describe, expect, it } from "vitest"
import { FuzzGenerator } from "../src/fuzz-generator.ts"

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

const TS = path.resolve(import.meta.dirname, "../..")

/** The `--endpoint-config` document that a run on the lane of the file `lane` under `ts/` gives the generator. */
const endpointsOn = (lane: string) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    const file = path.join(TS, lane)
    const read = yield* Effect.fromResult(Lane.parse(file, yield* fs.readFileString(file)))
    const parts = new Map(Object.entries(read.parts ?? {}).map(([kind, name]) => [kind, { kind, name, file: `${name}.toml`, value: {} }]))
    const view = yield* Effect.fromResult(LaneView.hostedOf({ id: "lab", file, lane: read, parts, operations: new Map(), capabilities: new Set() }, "simulated"))
    const dir = yield* fs.makeTempDirectoryScoped()
    const fuzz = yield* Effect.fromNullishOr(read.fuzz)
    yield* FuzzGenerator.prepared(view, fuzz, dir)
    const args = FuzzGenerator.argsOf(view, fuzz, { cells: "", calls: 1, cps: 1, seed: "1", audio: false }, dir)
    return JSON.parse(yield* fs.readFileString(args[args.indexOf("--endpoint-config") + 1]!))
  }).pipe(Effect.scoped, Effect.provide(NodeServices.layer), Effect.runPromise)

describe("where the generator binds the parties of its calls", () => {
  it("pins each call to the called party on a lane whose system the rig routes", async () => {
    expect(await endpointsOn("reference-pack/lanes/reference.toml")).toMatchObject({
      roles: { alice: "127.0.0.1:5170", bob: "127.0.0.1:5171", charlie: "127.0.0.1:5172", lb: "127.0.0.1:5160" },
      egress: "api-call-pin"
    })
  })

  it("pins none on a lane whose system routes the calls itself", async () => {
    expect(await endpointsOn("foreign-system-example/lanes/freeswitch.toml")).toMatchObject({
      roles: { alice: "127.0.0.1:5381", bob: "127.0.0.1:5382", charlie: "127.0.0.1:5383", lb: "127.0.0.1:5380" },
      egress: "transparent"
    })
  })
})
