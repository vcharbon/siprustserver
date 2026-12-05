/**
 * A cell's `call-records` claim on a hosted lane: where the pack's
 * `call-records` collector is `required` and not wired on a managed lane,
 * its batch is refused before any call; on a standing lane stating no record
 * source it is not, and each judged cell holds one informative, not
 * checkable `call-records` line saying the lane states none, which leaves its
 * status as it was. A standing lane wiring the collector, a managed lane and
 * the simulated lane get no such line.
 */
import { LaneView, type RigPath } from "@sip/rig"
import { describe, expect, it } from "vitest"
import { type Cell, type CellResult, errored } from "../src/cell.js"
import { callRecordsUnwiredOf, recordsLineOf, statesNoRecordSource, withRecordsLine } from "../src/claims.js"

/** A path whose `call-records` collector needs a `cdr-file` part, `required` where `required`. */
const rigOf = (required: boolean): RigPath.RigPath =>
  ({
    collectors: new Map([["call-records", { name: "call-records", manifest: { name: "call-records", needs: ["cdr-file"], required } }]])
  }) as unknown as RigPath.RigPath

/** A path defining no `call-records` collector. */
const BARE = { collectors: new Map() } as unknown as RigPath.RigPath

/** A hosted lane `edge` of `lifecycle`, naming a `cdr-file` part where `records`. */
const hostedOf = (lifecycle: "managed" | "standing", records: boolean): LaneView.Hosted => {
  const sim = LaneView.simulatedBuiltIn("sim", {})
  const parts = new Map(records ? [["cdr-file", { kind: "cdr-file", name: "edge", file: "targets/cdr-file/edge.toml", value: { file: "/r" } }]] : [])
  return {
    ...sim,
    id: "edge",
    kind: "hosted",
    loaded: { ...sim.loaded, parts },
    sip: { lifecycle }
  } as unknown as LaneView.Hosted
}

const cell = { id: "a" } as unknown as Cell

/** A judged result of `status`, holding `collected`. */
const judged = (status: CellResult["status"], collected?: CellResult["collected"]): CellResult => ({
  ...errored("edge", cell, ""),
  status,
  verdict: "ok",
  ...(collected === undefined ? {} : { collected })
})

const LINE = {
  name: "call-records",
  source: "rig",
  answer: "not-checkable",
  informative: true,
  message: "not requested: the lane states no record source"
}

describe("a cell's call-records claim on a hosted lane", () => {
  it("refuses the batch of a managed lane the required collector is not wired on, and not that of a standing lane stating no record source", () => {
    expect(callRecordsUnwiredOf(rigOf(true), hostedOf("managed", false))).toBe(
      "the required collector call-records is not wired on edge (it needs the part(s) cdr-file): " +
        "every cell's call records are judged, so the batch is refused before any call"
    )
    expect(callRecordsUnwiredOf(rigOf(true), hostedOf("standing", false))).toBeUndefined()
    expect(callRecordsUnwiredOf(rigOf(true), hostedOf("managed", true))).toBeUndefined()
    expect(callRecordsUnwiredOf(rigOf(false), hostedOf("managed", false))).toBeUndefined()
  })

  it("states no record source on a standing lane alone, where the collector is not wired or not defined", () => {
    expect(statesNoRecordSource(rigOf(true), hostedOf("standing", false))).toBe(true)
    expect(statesNoRecordSource(BARE, hostedOf("standing", true))).toBe(true)
    expect(statesNoRecordSource(rigOf(true), hostedOf("standing", true))).toBe(false)
    expect(statesNoRecordSource(rigOf(true), hostedOf("managed", false))).toBe(false)
    expect(statesNoRecordSource(rigOf(true), LaneView.simulatedBuiltIn("sim", {}))).toBe(false)
  })

  it("adds the informative line to a judged cell of a standing lane stating no record source, its status unchanged", () => {
    const line = recordsLineOf(rigOf(false), hostedOf("standing", false))
    expect(line).toEqual(LINE)
    expect(recordsLineOf(rigOf(false), hostedOf("managed", false))).toBeUndefined()
    expect(recordsLineOf(rigOf(false), hostedOf("standing", true))).toBeUndefined()
    for (const status of ["pass", "failure"] as const) {
      const added = withRecordsLine(judged(status), line)
      expect([added.status, added.collected]).toEqual([status, [LINE]])
    }
    const answered = { name: "call-records", source: "call-records", answer: "pass" } as const
    expect(withRecordsLine(judged("pass", [answered]), line).collected).toEqual([answered])
    expect(withRecordsLine(judged("error"), line).collected).toBeUndefined()
    expect(withRecordsLine(judged("pass"), undefined).collected).toBeUndefined()
  })
})
