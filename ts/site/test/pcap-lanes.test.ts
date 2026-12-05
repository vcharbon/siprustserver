/**
 * How a capture replay fits a lane (`pcap-lanes.ts`): a hosted lane with no
 * harness on its system's routing path runs none, unless the deployment
 * routes it otherwise and gives it `scripted-routing`; a lane lacking that
 * capability is forced.
 */
import type { LaneView } from "@sip/rig"
import { describe, expect, it } from "vitest"
import { fitOf } from "../src/pcap-lanes.ts"

/** A hosted lane `id` whose backend mode is `mode`, holding `capabilities`. */
const hosted = (id: string, mode: string, capabilities: ReadonlyArray<string>) =>
  ({ kind: "hosted", id, file: `lanes/${id}.toml`, backendMode: mode, capabilities: new Set(capabilities) }) as unknown as LaneView.View

describe("a capture replay's fit to a lane", () => {
  it("is none on a lane with no harness on its routing path, unless the lane has scripted-routing", () => {
    expect(fitOf(hosted("edge", "none", ["real-clock"])).fit).toBe("none")
    expect(fitOf(hosted("edge", "none", ["real-clock", "scripted-routing"]))).toEqual({ lane: "edge", fit: "fits", lacks: [], line: null })
  })

  it("is forced on a lane with a harness on its routing path that lacks scripted-routing", () => {
    expect(fitOf(hosted("edge", "http", ["real-clock"])).fit).toBe("forced")
  })
})
