/**
 * Where a hosted lane's system takes SIP from the called parties apart from
 * its ingress: the chain's last element's called side where it differs from
 * the first element's caller side, and none on a system of one address or a
 * chain stating no sides.
 */
import { describe, expect, it } from "vitest"
import * as LaneView from "../src/lane-view.js"

const element = (caller_side: string, called_side: string) =>
  ({ name: "b2bua", caller_side, called_side, media: false, call_id: "replaced" }) as const

describe("a chain's called side apart", () => {
  it("is the element's called side where it differs from its caller side", () => {
    expect(LaneView.calledSideApart({ elements: [element("192.0.2.10:5060", "192.0.2.20:5060")], media: false })).toBe(
      "192.0.2.20:5060"
    )
  })

  it("is none where the element takes both sides at one address, and on the in-process chain", () => {
    expect(LaneView.calledSideApart({ elements: [element("192.0.2.10:5060", "192.0.2.10:5060")], media: false })).toBeUndefined()
    expect(LaneView.calledSideApart(LaneView.IN_PROCESS)).toBeUndefined()
  })
})
