/** Which runs are told that their calls go one after another. */
import { CallFlow, defineBasicCase, defineFlow } from "@sip/basic-case"
import { describe, expect, it } from "vitest"
import { dialledIn, inTurnOf } from "../src/run-turns.ts"

const PARTIES = { caller: "sip:alice@atlanta.example.com", callee: "sip:5550101@biloxi.example.com" }

describe("the calls of a run that go one after another", () => {
  it("dial one number on a lane that tells its calls apart by it", () => {
    expect(inTurnOf("ruri-user", ["5550101", "5550102", "5550101"])).toContain("the calls to 5550101 go one after another")
    expect(inTurnOf("to-user", ["5550101", "5550101"])).toBeDefined()
  })

  it("are none where each dials its own, where a number is unknown, or on a lane that tells them apart otherwise", () => {
    expect(inTurnOf("ruri-user", ["5550101", "5550102", undefined, undefined])).toBeUndefined()
    expect(inTurnOf("header", ["5550101", "5550101"])).toBeUndefined()
    expect(inTurnOf(undefined, ["5550101", "5550101"])).toBeUndefined()
  })

  it("dial what the caller's INVITE states", () => {
    const basic = defineBasicCase({ title: "one", shape: "basic_call", ...PARTIES, final: [] })
    expect(dialledIn(basic.document)).toBe("5550101")
    const flow = new CallFlow()
    flow.send("A", { method: "OPTIONS", ruri: { frozen: PARTIES.callee } })
    expect(dialledIn(defineFlow({ title: "none", ...PARTIES, note: "no call" }, flow).document)).toBeUndefined()
  })
})
