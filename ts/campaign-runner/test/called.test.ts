/** The ends of a lane a document's endpoints are bound at. */
import type { Pivot } from "@sip/contracts"
import { describe, expect, it } from "vitest"
import { calledOf, dialledCallersOf, egressOf } from "../src/cases.js"

type Ends = Pick<Pivot.PivotV3, "actors" | "legs" | "calls">

const actor = (id: string, kind: "uac" | "uas", endpoint = id) => ({ id, kind, endpoint })

/** A document of `ends`, the rest of it read by nothing here. */
const document = (ends: Partial<Ends> & Record<"actors", unknown>): Pivot.PivotV3 =>
  ({ legs: [{ id: "A", actor: "caller", dir: "out" }], calls: [], ...ends }) as unknown as Pivot.PivotV3

describe("a document placing no call", () => {
  it("has its called party at the lane's called end", () => {
    const alone = document({ actors: [actor("caller", "uac"), actor("callee", "uas")] })
    expect([calledOf(alone), egressOf(alone), dialledCallersOf(alone)]).toEqual([["callee"], "callee", []])
  })

  it("has each called endpoint there once, and none a caller speaks from", () => {
    const shared = document({
      actors: [actor("caller", "uac"), actor("same", "uas", "caller"), actor("b", "uas"), actor("again", "uas", "b")]
    })
    expect(calledOf(shared)).toEqual(["b"])
  })
})

describe("an endpoint that places a call and is dialled", () => {
  const legs = [{ id: "A", actor: "a", dir: "out" }, { id: "B", actor: "b", dir: "in" }]
  const call = (caller: string, called: string) => ({ caller_leg: caller, attempts: [{ leg: called }] })
  const both = (...calls: ReadonlyArray<object>) =>
    document({ actors: [actor("a", "uac"), actor("b", "uas")], legs, calls } as unknown as Parameters<typeof document>[0])

  it("is at the end it is first met at", () => {
    const there = both(call("A", "B"), call("B", "A"))
    expect([calledOf(there), dialledCallersOf(there)]).toEqual([["b"], ["a"]])
    const back = both(call("B", "A"), call("A", "B"))
    expect([calledOf(back), dialledCallersOf(back)]).toEqual([["a"], ["b"]])
  })
})
