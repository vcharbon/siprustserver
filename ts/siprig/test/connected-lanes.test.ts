/** What the base says of a lane whose called end is over TCP or TLS and whose dials are pinned. */
import { Lane, LaneView } from "@sip/rig"
import * as Result from "effect/Result"
import { expect, it } from "vitest"
import { hostedRefusalOf } from "../src/base-hosted-lane.ts"

const RUNNER = { kind: "b2bua-runner", name: "lab", file: "runner.toml", value: { metrics: "127.0.0.1:9100", admin: "127.0.0.1:9101" } }

/** A standing lane whose system takes the caller's side at `callerSide`, the end `end` over TCP; with a `b2bua-runner` part where `isPinned`. */
const laneOf = (end: "caller" | "called", isPinned: boolean, callerSide = "127.0.0.2:5060"): LaneView.Hosted => {
  const [on, apart] = [`[${end}]\nat = "127.0.0.1:5071"\ntransport = "tcp"\n`, end === "caller" ? `called = "127.0.0.1:5070"\n` : `caller = "127.0.0.1"\n`]
  const text = `system = { caller_side = "${callerSide}", called_side = "127.0.0.3:5060" }\n${apart}${on}[correlation]\nstrategy = "to-user"\n`
  const parts = new Map(isPinned ? [["b2bua-runner", RUNNER]] : [])
  return Result.getOrThrow(Result.flatMap(Lane.parse("lab.toml", text), (lane) =>
    LaneView.hostedOf({ id: "lab", file: "lab.toml", lane, parts, operations: new Map(), capabilities: new Set() }, "simulated")))
}

/** The same system at two ports of one IP address, each dial pinned, the called end over TCP and the caller's over `transport`. */
const bothOver = (transport: "tcp" | "tls"): LaneView.Hosted => {
  const lane = laneOf("called", true, "127.0.0.3:5061")
  const { called } = lane.sip.over!
  return { ...lane, sip: { ...lane.sip, over: { called: called!, caller: { ...called!, transport } as never } } }
}

it("a called end on connections is refused where each dial pins its call and the sides are at two IP addresses: the pin states no address to dial from", () => {
  expect(hostedRefusalOf(laneOf("called", true))).toMatch(/^lab: .*127\.0\.0\.2:5060.*127\.0\.0\.3:5060.*name no b2bua-runner part/)
  expect(hostedRefusalOf(laneOf("called", true, "127.0.0.3:5061"))).toBeNull()
  expect(hostedRefusalOf(bothOver("tcp"))).toMatch(/^lab: .*127\.0\.0\.3:5061.*127\.0\.0\.3:5060/)
  expect(hostedRefusalOf(bothOver("tls"))).toBeNull()
  expect(hostedRefusalOf(laneOf("called", false))).toBeNull()
  expect(hostedRefusalOf(laneOf("caller", true))).toBeNull()
})
