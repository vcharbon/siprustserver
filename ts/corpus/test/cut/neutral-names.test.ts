/**
 * The name lines the neutral cut writes (`neutral-names.ts`): each written
 * case keyed by its caller leg's Call-ID and starting where its ingress is; a
 * Call-ID an earlier call of the capture keys, written or not, qualified by
 * the time its own call starts, so the keys of one capture are distinct and
 * the same calls key alike however many of them are written.
 */
import type { Cut } from "@sip/pipeline"
import { describe, expect, it } from "vitest"
import { nameLinesOf } from "../../src/cut/neutral-names.js"

const FLOWS = { legs: [{ call_id: "a@192.0.2.1" }, { call_id: "1-a@192.0.2.1" }, { call_id: "a@192.0.2.1" }, { call_id: "b@192.0.2.1" }, { call_id: "a@192.0.2.1" }] }

/** A call cut at the caller leg `leg`, its ingress at `at_us`. */
const call = (id: string, leg: number, at_us: number): Cut.CutCall =>
  ({
    id,
    uac: { leg, hop: 0 },
    uas: [],
    legs: [leg],
    callIds: [],
    ingress: { at_us, src: "192.0.2.9:5060", dst: "192.0.2.1:5060" }
  }) as unknown as Cut.CutCall

const CALLS = [call("cap-1", 0, 1_000), call("cap-2", 2, 2_000), call("cap-3", 3, 3_000)]

describe("the neutral cut's name lines", () => {
  it("key each case by its caller leg's Call-ID, the second call of one Call-ID qualified by when it starts", () => {
    expect(nameLinesOf(FLOWS as never, CALLS, new Set(["cap-1", "cap-2", "cap-3"]))).toEqual({
      "cap-1": { start: { at_us: 1_000, src: "192.0.2.9:5060", dst: "192.0.2.1:5060" }, callKey: "a@192.0.2.1" },
      "cap-2": { start: { at_us: 2_000, src: "192.0.2.9:5060", dst: "192.0.2.1:5060" }, callKey: "a@192.0.2.1#2000" },
      "cap-3": { start: { at_us: 3_000, src: "192.0.2.9:5060", dst: "192.0.2.1:5060" }, callKey: "b@192.0.2.1" }
    })
  })

  it("qualify calls of one Call-ID found with no ingress by their caller leg, so no two share a key", () => {
    const unplaced = (id: string, leg: number) => ({ ...call(id, leg, 0), ingress: undefined }) as unknown as Cut.CutCall
    const lines = nameLinesOf(FLOWS as never, [call("cap-1", 0, 1_000), unplaced("cap-2", 2), unplaced("cap-4", 4)], new Set(["cap-1", "cap-2", "cap-4"]))
    expect(Object.values(lines).map((line) => line.callKey)).toEqual(["a@192.0.2.1", "a@192.0.2.1#leg2", "a@192.0.2.1#leg4"])
  })

  it("write no line for a call the cut did not write, keying the others as when it is", () => {
    const lines = nameLinesOf(FLOWS as never, CALLS, new Set(["cap-2"]))
    expect(Object.keys(lines)).toEqual(["cap-2"])
    expect(lines["cap-2"]!.callKey).toBe("a@192.0.2.1#2000")
  })
})
