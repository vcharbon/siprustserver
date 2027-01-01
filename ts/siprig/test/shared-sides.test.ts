/** What is said of a lane whose system takes both sides at one IP address, an end of it over TCP or TLS. */
import { Lane, LaneView } from "@sip/rig"
import * as Result from "effect/Result"
import { expect, it } from "vitest"
import { LaneSuspicions } from "../src/lane-suspicions.ts"

const RUNNER = { kind: "b2bua-runner", name: "lab", file: "runner.toml", value: { metrics: "127.0.0.1:9100", admin: "127.0.0.1:9101" } }

/** A standing lane whose system takes the caller's side at `callerSide`, the end `end` over TCP and listening where `listens`; with a `b2bua-runner` part where `isPinned`. */
const laneOf = (end: "caller" | "called", isPinned: boolean, callerSide = "127.0.0.2:5060", listens = true): LaneView.Hosted => {
  const [on, apart] = [`[${end}]\nat = "127.0.0.1:5071"\ntransport = "tcp"\nlistens = ${listens}\n`, end === "caller" ? `called = "127.0.0.1:5070"\n` : `caller = "127.0.0.1"\n`]
  const text = `system = { caller_side = "${callerSide}", called_side = "127.0.0.3:5060" }\n${apart}${on}[correlation]\nstrategy = "to-user"\n`
  const parts = new Map(isPinned ? [["b2bua-runner", RUNNER]] : [])
  return Result.getOrThrow(Result.flatMap(Lane.parse("lab.toml", text), (lane) =>
    LaneView.hostedOf({ id: "lab", file: "lab.toml", lane, parts, operations: new Map(), capabilities: new Set() }, "simulated")))
}

it("two sides on one address are said not told apart where the sides are checked and a party on connections listens", () => {
  const said = (lane: LaneView.Hosted) => LaneSuspicions.sharedOf(lane)
  expect(said(laneOf("caller", true, "127.0.0.3:5061"))).toEqual([expect.stringMatching(/^127\.0\.0\.3 is the address of both sides of the system/)])
  expect(said(laneOf("caller", true, "127.0.0.3:5061"))).toEqual([expect.stringContaining("Give each side an address of its own")])
  expect(said(laneOf("called", true, "127.0.0.3:5061"))).toEqual([expect.not.stringContaining("Give each side")])
  expect(said(laneOf("caller", true))).toEqual([])
  expect(said(laneOf("caller", false, "127.0.0.3:5061"))).toEqual([])
  expect(said(laneOf("caller", true, "127.0.0.3:5061", false))).toEqual([])
})
