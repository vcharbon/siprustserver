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

describe("whether the audio of a run's calls is checked", () => {
  it.each([
    ["as the lane states", { audio: true }, undefined, true],
    ["as the run asks, off on a lane that states it on", { audio: true }, false, false],
    ["as the run asks, on on a lane that states it off", { audio: false }, true, true],
    ["not where neither says", {}, undefined, false]
  ])("%s", (_, lane, asked, checked) => {
    expect(FuzzGenerator.isAudioChecked(lane, asked)).toBe(checked)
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

/** The addresses of its system beside the one it is called at that a run on the real-clock lane of the text `lane` states to the generator. */
const systemAddressesOn = (lane: string): ReadonlyArray<string> => {
  const view = Result.getOrThrow(Result.flatMap(Lane.parse("lab.toml", lane), (read) =>
    LaneView.hostedOf({ id: "lab", file: "lab.toml", lane: read, parts: new Map(), operations: new Map(), capabilities: new Set() }, "simulated")))
  const args = FuzzGenerator.argsOf(Result.getOrThrow(FuzzLane.fuzzedOf(view)), { cells: "", calls: 1, cps: 1, seed: "1", audio: false }, "run")
  return args.flatMap((arg, at) => args[at - 1] === "--system-address" ? [arg] : [])
}

describe("the addresses of the system that a run states", () => {
  const ENDS = `caller = "192.0.2.1"\ncalled = "192.0.2.9:5060"\n[fuzz]\nmatch = "to-user"\n`
  const sides = (caller: string, called: string) => systemAddressesOn(`system = { caller_side = "${caller}", called_side = "${called}" }\n${ENDS}`)

  it("the one it calls the called parties from, where that is another than it is called at", () => {
    expect(sides("192.0.2.5:5060", "192.0.2.6:5060")).toEqual(["192.0.2.6:5060"])
    expect(sides("[2001:db8::5]:5060", "[2001:db8::6]:5060")).toEqual(["[2001:db8::6]:5060"])
    expect(sides("192.0.2.5:5060", "192.0.2.5:5060")).toEqual([])
  })

  it("none that no datagram comes from: port 0, a name", () => {
    expect(sides("192.0.2.5:5060", "192.0.2.6:0")).toEqual([])
    expect(sides("192.0.2.5:5060", "system.example:5060")).toEqual([])
  })

  it("on a chain, the side that faces the called parties alone", () => {
    const element = (name: string, caller: string, called: string) =>
      `[[target.chain]]\nname = "${name}"\ncaller_side = "${caller}"\ncalled_side = "${called}"\nmedia = false\ncall_id = "replaced"\n`
    const chain = element("first", "192.0.2.5:5060", "192.0.2.6:5060") + element("last", "192.0.2.7:5060", "192.0.2.8:5060")
    const ends = `[target.caller]\nhost = "192.0.2.1"\n[target.called]\naddresses = ["192.0.2.9:5060"]\n[fuzz]\nmatch = "to-user"\n`
    expect(systemAddressesOn(chain + ends)).toEqual(["192.0.2.8:5060"])
  })
})

it("a call placed again from another directory finds the addresses of its run", () => {
  const argument = FuzzGenerator.endpointsFile("runs/one")
  expect(path.isAbsolute(argument)).toBe(true)
})
