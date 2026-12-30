/** What a run asked for audio notes where no party of its cases talks (`run-audio.ts`). */
import { describe, expect, it } from "vitest"
import { RunAudio } from "../src/run-audio.ts"

const lane = (media: boolean, kind: "hosted" | "simulated" = "hosted") => ({ id: "lab", kind, chain: { media } })
const TALKING = { planes: ["signalling", "media"] as const }
const MUTE = { planes: ["signalling"] as const }

describe("a run asked for audio", () => {
  it("names the lane whose system no media crosses", () => {
    expect(RunAudio.silentOf("all", lane(false), [TALKING])).toMatch(/no media crosses the system of lab.*media = false/)
  })

  it("says of a simulated lane that it plays none, and nothing of its file", () => {
    expect(RunAudio.silentOf("all", lane(false, "simulated"), [TALKING])).toMatch(/^nobody talked: a simulated lane plays no audio/)
  })

  it("says how a case asks its parties to talk where none does", () => {
    expect(RunAudio.silentOf("failing", lane(true), [MUTE])).toMatch(/no case asks for it.*planes: \["signalling", "media"\]/)
  })

  it("notes nothing where a case talks, or where no audio is asked for", () => {
    expect(RunAudio.silentOf("all", lane(true), [MUTE, TALKING])).toBeUndefined()
    expect([RunAudio.silentOf(undefined, lane(false), [TALKING]), RunAudio.silentOf("none", lane(false), [TALKING])]).toEqual([undefined, undefined])
  })
})
