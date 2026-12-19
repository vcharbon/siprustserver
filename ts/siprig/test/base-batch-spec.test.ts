/**
 * The batch-spec of a hosted lane's batch process: a lane stating a
 * `[correlation]` on fixed called addresses carries it, with those addresses,
 * to the batch's one multiplexer; any other lane's batch-spec is written byte
 * for byte as it is without the key, and a cell's lane block is the same
 * whether its lane states a correlation or not.
 */
import * as Batch from "@sip/lab-host/replay-batch"
import { type Lane, LaneView } from "@sip/rig"
import { describe, expect, it } from "vitest"
import { correlationOf, wiringOf } from "../src/base-hosted-lane.ts"
import { laneBlockOf } from "../src/base-lane-hosting.ts"

const FIXED: LaneView.CalledEnd = { kind: "fixed", addresses: ["192.0.2.2:5062", "192.0.2.3:5062"] }

/** A standing hosted lane `edge` binding its called endpoints at `called`, its file stating `correlation` where given. */
const hosted = (called: LaneView.CalledEnd, correlation?: Lane.Correlation): LaneView.Hosted => {
  const element = { name: "proxy", caller_side: "192.0.2.10:5060", called_side: "192.0.2.10:5060", media: false, call_id: "kept" }
  const lane = { schema: "lane.v1", clock: "real", ...(correlation === undefined ? {} : { correlation }) }
  return {
    ...LaneView.simulatedBuiltIn("sim", {}),
    id: "edge",
    kind: "hosted",
    chain: { elements: [element], media: false },
    sip: { ingress: "192.0.2.10:5060", lifecycle: "standing", called },
    loaded: { id: "edge", file: "lanes/edge.toml", lane, parts: new Map(), capabilities: new Set() }
  } as unknown as LaneView.Hosted
}

const specOf = (lane: LaneView.Hosted) => JSON.stringify(Batch.batchSpec(lane, { ...wiringOf(undefined), ...correlationOf(lane) }, "/w", undefined))

describe("a hosted lane's batch-spec", () => {
  it("carries a stated correlation with the fixed called addresses its multiplexer binds", () => {
    const correlation: Lane.Correlation = { strategy: "header", name: "X-Case", window_ms: 2000 }
    expect(correlationOf(hosted(FIXED, correlation))).toEqual({
      correlation: { strategy: "header", name: "X-Case", window_ms: 2000, addresses: ["192.0.2.2:5062", "192.0.2.3:5062"] }
    })
    expect(specOf(hosted(FIXED, { strategy: "ruri-user" }))).toBe(
      `{"lane":"edge","correlation":{"strategy":"ruri-user","addresses":["192.0.2.2:5062","192.0.2.3:5062"]},"work_dir":"/w"}`
    )
  })

  it("writes a lane stating none byte for byte as before, and names no correlation where the lane binds no fixed address", () => {
    expect(specOf(hosted(FIXED))).toBe(`{"lane":"edge","work_dir":"/w"}`)
    expect(correlationOf(hosted({ kind: "host", host: "192.0.2.2" }, { strategy: "ruri-user" }))).toEqual({})
  })

  it("leaves a cell's lane block as it is", () => {
    const cell = { egress: "bob", planes: ["signalling"] } as const
    expect(JSON.stringify(laneBlockOf(hosted(FIXED, { strategy: "ruri-user" }), cell))).toBe(JSON.stringify(laneBlockOf(hosted(FIXED), cell)))
  })
})
