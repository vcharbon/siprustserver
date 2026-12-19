/**
 * A cell's `call-records` claim on a hosted lane: where the pack's
 * `call-records` collector is `required` and not wired on the lane, managed
 * or standing, its batch is refused before any call, unless the lane states
 * `call-records` among the checks it does not make (`[not_checked]`); a lane
 * wiring the collector, and a path where it is not required, are never
 * refused for it.
 */
import { LaneView, type RigPath } from "@sip/rig"
import { describe, expect, it } from "vitest"
import { callRecordsUnwiredOf } from "../src/claims.js"

/** A path whose `call-records` collector needs a `cdr-file` part, `required` where `required`. */
const rigOf = (required: boolean): RigPath.RigPath =>
  ({
    collectors: new Map([["call-records", { name: "call-records", manifest: { name: "call-records", needs: ["cdr-file"], required } }]])
  }) as unknown as RigPath.RigPath

/**
 * A hosted lane `edge` of `lifecycle`, naming a `cdr-file` part where
 * `records`, excluding the `call-records` collector where `excluded`, and
 * stating it does not check call records where `unchecked`.
 */
const hostedOf = (lifecycle: "managed" | "standing", records: boolean, excluded = false, unchecked = false): LaneView.Hosted => {
  const sim = LaneView.simulatedBuiltIn("sim", {})
  const parts = new Map(records ? [["cdr-file", { kind: "cdr-file", name: "edge", file: "targets/cdr-file/edge.toml", value: { file: "/r" } }]] : [])
  const lane = excluded ? { ...sim.loaded.lane, collectors: { exclude: ["call-records"] } } : sim.loaded.lane
  const notChecked = unchecked ? { notChecked: new Map([["call-records", "the rig reads no call record of this system"]]) } : {}
  return {
    ...sim,
    id: "edge",
    kind: "hosted",
    loaded: { ...sim.loaded, lane, parts, ...notChecked },
    sip: { lifecycle }
  } as unknown as LaneView.Hosted
}

const REFUSED = "the required collector call-records is not wired on edge (it needs the part(s) cdr-file): " +
  "every cell's call records are judged, so the batch is refused before any call"

describe("a cell's call-records claim on a hosted lane", () => {
  it("refuses the batch of a lane the required collector is not wired on, managed or standing", () => {
    expect(callRecordsUnwiredOf(rigOf(true), hostedOf("managed", false))).toBe(REFUSED)
    expect(callRecordsUnwiredOf(rigOf(true), hostedOf("standing", false))).toBe(REFUSED)
    expect(callRecordsUnwiredOf(rigOf(true), hostedOf("standing", true, true))).toBe(REFUSED)
  })

  it("refuses no batch of a lane stating it does not check call records, of a lane wiring the collector, or where it is not required", () => {
    expect(callRecordsUnwiredOf(rigOf(true), hostedOf("standing", false, false, true))).toBeUndefined()
    expect(callRecordsUnwiredOf(rigOf(true), hostedOf("managed", false, false, true))).toBeUndefined()
    expect(callRecordsUnwiredOf(rigOf(true), hostedOf("managed", true))).toBeUndefined()
    expect(callRecordsUnwiredOf(rigOf(false), hostedOf("managed", false))).toBeUndefined()
  })
})
