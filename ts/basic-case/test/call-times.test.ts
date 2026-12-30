/** How long a basic call rings, stays up and is talked in, as its `params` state. */
import { Flow } from "@sip/contracts"
import { expect, it } from "vitest"
import { type BasicCase, defineBasicCase } from "../src/index.js"

const PARTIES = { caller: "sip:alice@atlanta.example.com", callee: "sip:bob@biloxi.example.com", final: [] }

type Timed = Pick<Extract<BasicCase, { readonly shape: "basic_call" }>, "params" | "planes">

/** The ms the callee waits before its 200 and the ender before its BYE, and until when each party of the case talks. */
const timesOf = (more: Timed) => {
  const { flow, media } = defineBasicCase({ title: "timed", shape: "basic_call", ...PARTIES, ...more }).document
  const steps = flow.flatMap(Flow.flowNodeSteps).filter((step) => step.op === "send")
  const ms = (found: (step: (typeof steps)[number]) => boolean) => steps.find(found)?.delay.ms
  return {
    rings: ms((step) => step.leg === "B" && step.msg.status === 200),
    holds: ms((step) => step.msg.method === "BYE"),
    talksUntil: [...new Set((media?.streams ?? []).map(({ start, span_us }) => (start.after_us + span_us) / 1000))]
  }
}

it("rings and stays up for the times it states", () => {
  expect(timesOf({ params: { ringsMs: 3_000, holdsMs: 5_000 } })).toEqual({ rings: 3_000, holds: 5_000, talksUntil: [] })
  expect(timesOf({})).toEqual({ rings: 40, holds: 200, talksUntil: [] })
})

it("has both parties talk until just before the hang-up", () => {
  const planes = ["signalling", "media"] as const
  expect(timesOf({ planes })).toEqual({ rings: 40, holds: 650, talksUntil: [600] })
  expect(timesOf({ planes, params: { holdsMs: 5_000 } })).toEqual({ rings: 40, holds: 5_000, talksUntil: [4_940] })
})

it("is refused with a time that is none", () => {
  expect(() => timesOf({ params: { holdsMs: -1 } })).toThrow(/holdsMs/)
})
