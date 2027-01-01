/** Where the endpoints of a case bind on a lane whose caller is over TLS, and which cases it cannot place. */
import { Lane, LaneView } from "@sip/rig"
import * as Result from "effect/Result"
import { expect, it } from "vitest"
import { endpointAddresses, unplacedOf } from "../src/lanes.js"

/** The lane whose callers are at `caller`, an end of the lane file. */
const laneOf = (caller: string): LaneView.Hosted => {
  const file = "/lab/lanes/lab.toml"
  const text = `system = { caller_side = "192.0.2.10:5061", called_side = "192.0.2.10:5060" }\ncalled = "192.0.2.21:5060"\n[caller]\n${caller}\n[correlation]\nstrategy = "to-user"\n`
  return Result.getOrThrow(Result.flatMap(Lane.parse(file, text), (lane) =>
    LaneView.hostedOf({ id: "lab", file, lane, parts: new Map(), operations: new Map(), capabilities: new Set() }, "simulated")))
}

const overTls = laneOf(`at = "192.0.2.20:5061"\ntransport = "tls"\ncertificates = "."\nname = "customer"\nsystem_name = "sbc.example"`)
const overUdp = laneOf(`at = "192.0.2.20"`)
const cell = { ref: "one", endpoints: ["bob", "alice"], called: ["bob"] }

it("a caller over TLS is at its fixed address, one over UDP on a port the OS places", () => {
  expect(endpointAddresses(overTls, cell)).toEqual({ bob: "192.0.2.21:5060", alice: "192.0.2.20:5061" })
  expect(endpointAddresses(overUdp, cell)).toEqual({ bob: "192.0.2.21:5060", alice: "192.0.2.20:0" })
})

it("a caller that is dialled later is placed where the system has an address or a connection to it", () => {
  const both = { ...cell, dialledCallers: ["alice"] }
  expect(unplacedOf(overTls, both)).toBeUndefined()
  expect(unplacedOf(overUdp, both)).toMatch(/not-runnable.*alice/)
})

it("a case of more callers than the lane has addresses over TLS is not placed", () => {
  const two = { ...cell, endpoints: ["bob", "alice", "carol"] }
  expect(unplacedOf(overTls, two)).toMatch(/not-runnable.*binds 1 calling endpoint\(s\).*has 2/)
  expect(unplacedOf(overUdp, two)).toBeUndefined()
})
