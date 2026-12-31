/** The addresses a lane's locks take for the generator of drawn calls. */
import { Lane, LaneView } from "@sip/rig"
import * as Effect from "effect/Effect"
import * as Result from "effect/Result"
import { expect, it } from "vitest"
import { laneOf } from "../src/lane-hosting.js"

/** The addresses the orchestrator locks for a lane whose `[fuzz]` table ends with `stated`. */
const lockedWith = (stated: string) => {
  const file = "lanes/lab.toml"
  const text = `system = "192.0.2.5:5060"\ncalled = "192.0.2.1:5060"\ncaller = "192.0.2.1"\n[sip]\nup = "start it"\n[fuzz]\nmatch = "to-user"\ncalled = "192.0.2.1:5071"\n${stated}`
  return Lane.parse(file, text).pipe(
    Result.flatMap((lane) => LaneView.hostedOf({ id: "lab", file, lane, parts: new Map(), operations: new Map(), capabilities: new Set() }, "simulated")),
    Result.map((view) => laneOf(view).addresses),
    Effect.fromResult,
    Effect.runSync
  )
}

it("locks the address of each party of a drawn call, as stated or beside the called party's", () => {
  const system = ["192.0.2.1:5060", "192.0.2.5:5060"]
  expect(lockedWith("")).toEqual([...system, "192.0.2.1:5070", "192.0.2.1:5071", "192.0.2.1:5072"].sort())
  expect(lockedWith(`caller = "192.0.2.2:5071"\ntransfer = "192.0.2.3:5071"\n`)).toEqual([...system, "192.0.2.1:5071", "192.0.2.2:5071", "192.0.2.3:5071"].sort())
})
