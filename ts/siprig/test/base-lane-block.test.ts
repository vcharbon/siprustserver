/**
 * The lane block of a cell's run-spec: the simulated lane names its egress
 * alone; a declared simulated lane its name too, and where it lays out its
 * fabric its sides there and the `rewrite` SDP plane, shape-mode media for a
 * cell asking for it where its target carries media, kept and judged as a
 * hosted lane's; a hosted lane its ingress and egress, its called side where its
 * element takes it at an address of its own (a lane of one address names
 * none, its block pinned byte for byte), and, where its target carries
 * media, the `rewrite` SDP plane for every cell and shape-mode media for a
 * cell asking for media, which keeps its audio at the run's level where that
 * is not `none` and is judged by audio where the lane says so. A standing lane binding its called endpoints at fixed
 * addresses and naming no `b2bua-runner` part states its system routes
 * itself; any other lane's block, a managed lane's at fixed addresses and a
 * standing one's naming the runner part included, states nothing of it.
 */
import { LaneView } from "@sip/rig"
import { describe, expect, it } from "vitest"
import { RUNNER_PART } from "../src/base-hosted-lane.ts"
import { laneBlockOf } from "../src/base-lane-hosting.ts"

const SIGNALLING = { egress: "bob", planes: ["signalling"] } as const
const MEDIA = { egress: "bob", planes: ["signalling", "media"] } as const

/**
 * A hosted lane `edge` at 192.0.2.10:5060 whose one element carries media
 * where `media`, taking the called side at `calledSide`.
 */
const hosted = (media: boolean, calledSide = "192.0.2.10:5060"): LaneView.View => {
  const element = { name: "b2bua", caller_side: "192.0.2.10:5060", called_side: calledSide, media, call_id: "replaced" }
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

  it("names a declared simulated lane, and where it lays out its fabric its sides there, every description rewritten", () => {
    const declared: LaneView.Simulated = { ...LaneView.simulatedBuiltIn("fake", {}), declared: true }
    expect(laneBlockOf(declared, SIGNALLING)).toEqual({ kind: "simulated", name: "fake", egress_endpoint: "bob" })
    const element = { name: "b2bua", caller_side: "192.0.2.10:5060", called_side: "192.0.2.11:5060", media: false, call_id: "replaced" as const }
    const laidOut: LaneView.Simulated = {
      ...declared,
      chain: { elements: [element], media: false },
      fabric: { ingress: "192.0.2.10:5060", caller_host: "192.0.2.1", called: { kind: "fixed", addresses: ["192.0.2.3:5062"] } }
    }
    expect(JSON.stringify(laneBlockOf(laidOut, SIGNALLING))).toBe(
      `{"kind":"simulated","name":"fake","ingress":"192.0.2.10:5060","called_side":"192.0.2.11:5060","egress_endpoint":"bob","sdp":"rewrite"}`
    )
    expect(laneBlockOf(laidOut, MEDIA)).not.toHaveProperty("media")
  })

  it("plays a cell's media in shape mode on a declared simulated lane whose target carries media, its audio kept and judged as a hosted lane's", () => {
    const element = { name: "b2bua", caller_side: "192.0.2.10:5060", called_side: "192.0.2.11:5060", media: true, call_id: "replaced" as const }
    const lane: LaneView.Simulated = {
      ...LaneView.simulatedBuiltIn("fake-media", {}),
      declared: true,
      chain: { elements: [element], media: true },
      fabric: { ingress: "192.0.2.10:5060", caller_host: "192.0.2.1", called: { kind: "host", host: "192.0.2.2" } },
      byAudio: { judged_by: "audio" }
    }
    expect(laneBlockOf(lane, MEDIA, "failing")).toEqual({
      kind: "simulated",
      name: "fake-media",
      ingress: "192.0.2.10:5060",
      called_side: "192.0.2.11:5060",
      egress_endpoint: "bob",
      sdp: "rewrite",
      media: "shape",
      keep_audio: "failing",
      media_judged_by: "audio"
    })
    expect(laneBlockOf(lane, SIGNALLING)).not.toHaveProperty("media")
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

  it("asks a cell played in shape mode to keep its audio at the run's level, and states nothing of it at none or elsewhere", () => {
    const shaped = { kind: "hosted", name: "edge", ingress: "192.0.2.10:5060", egress_endpoint: "bob", sdp: "rewrite", media: "shape" }
    expect(laneBlockOf(hosted(true), MEDIA, "failing")).toEqual({ ...shaped, keep_audio: "failing" })
    expect(laneBlockOf(hosted(true), MEDIA, "all")).toEqual({ ...shaped, keep_audio: "all" })
    expect(laneBlockOf(hosted(true), MEDIA, "none")).toEqual(shaped)
    expect(laneBlockOf(hosted(true), SIGNALLING, "all")).not.toHaveProperty("keep_audio")
    expect(laneBlockOf(hosted(false), MEDIA, "all")).not.toHaveProperty("keep_audio")
    expect(laneBlockOf(LaneView.simulatedBuiltIn("sim", {}), MEDIA, "all")).not.toHaveProperty("keep_audio")
  })

  it("writes a lane of one address byte for byte as it is, naming no called side", () => {
    expect(JSON.stringify(laneBlockOf(hosted(false), MEDIA))).toBe(
      `{"kind":"hosted","name":"edge","ingress":"192.0.2.10:5060","egress_endpoint":"bob"}`
    )
    expect(JSON.stringify(laneBlockOf(hosted(true), MEDIA, "failing"))).toBe(
      `{"kind":"hosted","name":"edge","ingress":"192.0.2.10:5060","egress_endpoint":"bob","sdp":"rewrite","media":"shape","keep_audio":"failing"}`
    )
  })

  it("states the system routes itself on a standing lane binding its called endpoints at fixed addresses and naming no runner part, and pins the dial elsewhere", () => {
    const blockOn = (lifecycle: "managed" | "standing", called: LaneView.CalledEnd, runner: boolean) => {
      const lane = hosted(false) as LaneView.Hosted
      const parts = new Map(runner ? [[RUNNER_PART, { kind: RUNNER_PART, name: "edge", file: "targets/b2bua-runner/edge.toml", value: {} }]] : [])
      return JSON.stringify(laneBlockOf({ ...lane, sip: { ...lane.sip, lifecycle, called }, loaded: { ...lane.loaded, parts } }, SIGNALLING))
    }
    const fixed = { kind: "fixed", addresses: ["192.0.2.30:5060"] } as const
    const placed = { kind: "host", host: "192.0.2.30" } as const
    const pinned = `{"kind":"hosted","name":"edge","ingress":"192.0.2.10:5060","egress_endpoint":"bob"}`
    expect(blockOn("standing", fixed, false)).toBe(
      `{"kind":"hosted","name":"edge","ingress":"192.0.2.10:5060","egress_endpoint":"bob","routes_itself":true}`
    )
    expect([
      blockOn("standing", fixed, true),
      blockOn("standing", placed, false),
      blockOn("standing", placed, true),
      blockOn("managed", fixed, true),
      blockOn("managed", placed, true),
      blockOn("managed", fixed, false)
    ]).toEqual([pinned, pinned, pinned, pinned, pinned, pinned])
  })

  it("asks a cell played in shape mode to judge its media by audio where its lane says so, and states nothing of it elsewhere", () => {
    const byAudio = (lane: LaneView.View, depth?: number): LaneView.View =>
      ({ ...lane, byAudio: depth === undefined ? { judged_by: "audio" } : { judged_by: "audio", playout_depth_ms: depth } }) as LaneView.View
    expect(JSON.stringify(laneBlockOf(byAudio(hosted(true), 120), MEDIA, "failing"))).toBe(
      `{"kind":"hosted","name":"edge","ingress":"192.0.2.10:5060","egress_endpoint":"bob","sdp":"rewrite","media":"shape",` +
        `"keep_audio":"failing","media_judged_by":"audio","playout_depth_ms":120}`
    )
    expect(JSON.stringify(laneBlockOf(byAudio(hosted(true)), MEDIA))).toBe(
      `{"kind":"hosted","name":"edge","ingress":"192.0.2.10:5060","egress_endpoint":"bob","sdp":"rewrite","media":"shape","media_judged_by":"audio"}`
    )
    expect(laneBlockOf(byAudio(hosted(true), 120), SIGNALLING)).not.toHaveProperty("media_judged_by")
    expect(laneBlockOf(byAudio(hosted(false), 120), MEDIA)).not.toHaveProperty("media_judged_by")
  })

  it("names the called side where the element takes it at an address of its own", () => {
    expect(JSON.stringify(laneBlockOf(hosted(true, "192.0.2.20:5060"), MEDIA))).toBe(
      `{"kind":"hosted","name":"edge","ingress":"192.0.2.10:5060","called_side":"192.0.2.20:5060","egress_endpoint":"bob",` +
        `"sdp":"rewrite","media":"shape"}`
    )
  })
})
