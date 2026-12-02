/**
 * The shapes of case a lane may leave out, read off a pivot document, and why
 * a lane leaves out a cell of one: an INVITE a leg sends again after a 401 or
 * a 407 to its INVITE is `invite-resent-after-challenge`; a challenge with no
 * INVITE after it, or a final of another status, is not.
 */
import type { Flow } from "@sip/contracts"
import { LaneDifferences } from "@sip/rig"
import { describe, expect, it } from "vitest"
import { leftOutOf, shapesOf } from "../src/shapes.js"

const DELAY: Flow.Delay = { ms: 0, from: "trigger" as Flow.Delay["from"], compressible: true, timer_linked: false }

const step = (id: string, leg: string, op: "send" | "expect", msg: Flow.Step["msg"], inDialog = false): Flow.Step => ({
  id,
  leg,
  op,
  msg,
  delay: DELAY,
  ...(inDialog ? { in_dialog: true } : {})
})

const invite = (id: string, op: "send" | "expect"): Flow.Step => step(id, "a1", op, { method: "INVITE" })
const final = (id: string, status: number): Flow.Step => step(id, "a1", "expect", { status, "cseq-method": "INVITE" })
const ack = (id: string): Flow.Step => step(id, "a1", "send", { method: "ACK" })

describe("the shapes of a document", () => {
  it("hold an INVITE a leg sends again after a 407 or a 401 to its INVITE", () => {
    for (const status of [401, 407]) {
      expect(shapesOf({ flow: [invite("s1", "send"), final("s2", status), ack("s3"), invite("s4", "send")] }))
        .toEqual(["invite-resent-after-challenge"])
    }
  })

  it("hold none for a challenge the leg sends no INVITE after, another final, or an INVITE on another leg", () => {
    expect(shapesOf({ flow: [invite("s1", "send"), final("s2", 407), ack("s3")] })).toEqual([])
    expect(shapesOf({ flow: [invite("s1", "send"), final("s2", 486), ack("s3"), invite("s4", "send")] })).toEqual([])
    const other = step("s4", "a2", "send", { method: "INVITE" })
    expect(shapesOf({ flow: [invite("s1", "send"), final("s2", 407), ack("s3"), other] })).toEqual([])
  })

  it("hold none for a re-INVITE inside the dialog after a challenge to it", () => {
    const reinvite = step("s6", "a1", "send", { method: "INVITE" }, true)
    const challenged = step("s7", "a1", "expect", { status: 401, "cseq-method": "INVITE" }, true)
    const again = step("s8", "a1", "send", { method: "INVITE" }, true)
    expect(shapesOf({ flow: [invite("s1", "send"), final("s2", 200), reinvite, challenged, again] })).toEqual([])
  })
})

describe("why a lane leaves out a cell", () => {
  const lane = {
    id: "hosted",
    differences: { ...LaneDifferences.NONE, leavesOut: [{ shape: "invite-resent-after-challenge" as const, reason: "not a goal of the lane" }] }
  }

  it("names the shape, the lane and its reason, an exclusion", () => {
    expect(leftOutOf(lane, ["invite-resent-after-challenge"])).toBe("excluded: invite-resent-after-challenge on hosted: not a goal of the lane")
  })

  it("is none for a cell of no shape it leaves out, and on a lane stating no difference", () => {
    expect(leftOutOf(lane, [])).toBeUndefined()
    expect(leftOutOf({ id: "plain" }, ["invite-resent-after-challenge"])).toBeUndefined()
  })
})
