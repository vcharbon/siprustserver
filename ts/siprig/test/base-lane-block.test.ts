/**
 * The lane block of a cell's run-spec: the simulated lane names its egress
 * alone; a hosted lane its ingress and egress, and, where its target carries
 * media, the `rewrite` SDP plane for every cell and shape-mode media for a
 * cell asking for media.
 */
import { LaneView } from "@sip/rig"
import { describe, expect, it } from "vitest"
import { laneBlockOf } from "../src/base-lane-hosting.ts"

const SIGNALLING = { egress: "bob", planes: ["signalling"] } as const
const MEDIA = { egress: "bob", planes: ["signalling", "media"] } as const

/** A hosted lane `edge` at 192.0.2.10:5060 whose one element carries media where `media`. */
const hosted = (media: boolean): LaneView.View => {
  const element = { name: "b2bua", caller_side: "192.0.2.10:5060", called_side: "192.0.2.10:5060", media, call_id: "replaced" }
  return {
    ...LaneView.simulatedBuiltIn("sim", {}),
    id: "edge",
    kind: "hosted",
    chain: { elements: [element], media },
    sip: { ingress: "192.0.2.10:5060" }
  } as unknown as LaneView.View
}

describe("a cell's lane block", () => {
  it("names the simulated lane's egress alone, a cell asking for media included", () => {
    expect(laneBlockOf(LaneView.simulatedBuiltIn("sim", {}), MEDIA)).toEqual({ kind: "simulated", egress_endpoint: "bob" })
  })

  it("rides the descriptions as stored and plays no media on a hosted lane whose target carries none", () => {
    expect(laneBlockOf(hosted(false), MEDIA)).toEqual({
      kind: "hosted",
      name: "edge",
      ingress: "192.0.2.10:5060",
      egress_endpoint: "bob"
    })
  })

  it("rewrites every description on a hosted lane whose target carries media, and plays a cell's media in shape mode where it asks for it", () => {
    expect([laneBlockOf(hosted(true), SIGNALLING), laneBlockOf(hosted(true), MEDIA)]).toEqual([
      { kind: "hosted", name: "edge", ingress: "192.0.2.10:5060", egress_endpoint: "bob", sdp: "rewrite" },
      { kind: "hosted", name: "edge", ingress: "192.0.2.10:5060", egress_endpoint: "bob", sdp: "rewrite", media: "shape" }
    ])
  })
})
