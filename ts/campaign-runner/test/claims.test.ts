/**
 * A cell's `call-records` claim on a hosted lane: where the pack's
 * `call-records` collector is `required` and not wired on a managed lane,
 * its batch is refused before any call; on a standing lane whose records the
 * rig reads none of it is not, and each judged cell holds one informative,
 * not checkable `call-records` line saying why (the lane states no record
 * source, it states one and excludes the collector, or the path defines no
 * collector), which leaves its status as it was. A standing lane wiring the
 * collector, a managed lane and the simulated lane get no such line.
 */
import { LaneView, type RigPath } from "@sip/rig"
import { describe, expect, it } from "vitest"
import { type Cell, type CellResult, errored } from "../src/cell.js"
import { callRecordsUnwiredOf, readsNoRecordsOf, recordsLineOf, withRecordsLine } from "../src/claims.js"

/** A path whose `call-records` collector needs a `cdr-file` part, `required` where `required`. */
const rigOf = (required: boolean): RigPath.RigPath =>
  ({
    collectors: new Map([["call-records", { name: "call-records", manifest: { name: "call-records", needs: ["cdr-file"], required } }]])
  }) as unknown as RigPath.RigPath

/** A path defining no `call-records` collector. */
const BARE = { collectors: new Map() } as unknown as RigPath.RigPath

/** A hosted lane `edge` of `lifecycle`, naming a `cdr-file` part where `records`, and excluding the `call-records` collector where `excluded`. */
const hostedOf = (lifecycle: "managed" | "standing", records: boolean, excluded = false): LaneView.Hosted => {
  const sim = LaneView.simulatedBuiltIn("sim", {})
  const parts = new Map(records ? [["cdr-file", { kind: "cdr-file", name: "edge", file: "targets/cdr-file/edge.toml", value: { file: "/r" } }]] : [])
  const lane = excluded ? { ...sim.loaded.lane, collectors: { exclude: ["call-records"] } } : sim.loaded.lane
  return {
    ...sim,
    id: "edge",
    kind: "hosted",
    loaded: { ...sim.loaded, lane, parts },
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

/** The informative `call-records` line saying `message`. */
const lineSaying = (message: string) => ({
  name: "call-records",
  source: "rig",
  answer: "not-checkable",
  informative: true,
  message
})

const LINE = lineSaying("not requested: the lane states no record source")

describe("a cell's call-records claim on a hosted lane", () => {
  it("refuses the batch of a managed lane the required collector is not wired on, and not that of a standing lane whose records the rig reads none of", () => {
    expect(callRecordsUnwiredOf(rigOf(true), hostedOf("managed", false))).toBe(
      "the required collector call-records is not wired on edge (it needs the part(s) cdr-file): " +
        "every cell's call records are judged, so the batch is refused before any call"
    )
    expect(callRecordsUnwiredOf(rigOf(true), hostedOf("standing", false))).toBeUndefined()
    expect(callRecordsUnwiredOf(rigOf(true), hostedOf("standing", true, true))).toBeUndefined()
    expect(callRecordsUnwiredOf(rigOf(true), hostedOf("managed", true))).toBeUndefined()
    expect(callRecordsUnwiredOf(rigOf(false), hostedOf("managed", false))).toBeUndefined()
  })

  it("reads no records of a standing lane alone, where the collector is not wired or not defined", () => {
    expect(readsNoRecordsOf(rigOf(true), hostedOf("standing", false))).toBe(true)
    expect(readsNoRecordsOf(rigOf(true), hostedOf("standing", true, true))).toBe(true)
    expect(readsNoRecordsOf(BARE, hostedOf("standing", true))).toBe(true)
    expect(readsNoRecordsOf(rigOf(true), hostedOf("standing", true))).toBe(false)
    expect(readsNoRecordsOf(rigOf(true), hostedOf("managed", false))).toBe(false)
    expect(readsNoRecordsOf(rigOf(true), LaneView.simulatedBuiltIn("sim", {}))).toBe(false)
  })

  it("says the lane states no record source where it lacks the part the collector needs, excluded or not", () => {
    expect(recordsLineOf(rigOf(true), hostedOf("standing", false))).toEqual(LINE)
    expect(recordsLineOf(rigOf(true), hostedOf("standing", false, true))).toEqual(LINE)
  })

  it("says the lane states a record source and excludes the collector where it has the part the collector needs", () => {
    expect(recordsLineOf(rigOf(true), hostedOf("standing", true, true))).toEqual(
      lineSaying("not requested: the lane states a record source and excludes the call-records collector")
    )
  })

  it("says the path defines no collector where it defines no call-records collector, whatever parts the lane names", () => {
    const line = lineSaying("not requested: the rig path defines no call-records collector")
    expect(recordsLineOf(BARE, hostedOf("standing", true))).toEqual(line)
    expect(recordsLineOf(BARE, hostedOf("standing", false))).toEqual(line)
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
