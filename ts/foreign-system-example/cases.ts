/**
 * The example's two calls, written with the reference pack's call kit (`calls/shared/call.ts`)
 * and nothing of the system that relays them: Alice dials a number, her INVITE carrying her offer
 * (RFC 3264, one PCMU stream); the called party rings with a 180 carrying no description, then
 * answers with a 200 carrying its answer; Alice acknowledges it; each party talks
 * {@link TALK_MS}; one party hangs up and the other answers its BYE 200 (RFC 3261 §13, §15). In
 * the first call Alice hangs up, in the second the called party does. Each call dials its own
 * number, so that a system routing by the dialled user can tell them apart.
 */
import {
  answer,
  type CallCell,
  cellOf,
  Descriptions,
  dial,
  hangUp,
  type Leg,
  provisional,
  type Talk
} from "@sip/reference-pack/calls/shared/call.ts"
import { CallFlow } from "@sip/basic-case"

/** How long each party talks, in ms: 30 packets. */
const TALK_MS = 600

/** How long after the call is answered the party hanging up sends its BYE, in ms: past the end of each party's talk. */
const BYE_AFTER_MS = 700

/** The number the first call dials. */
export const FIRST = "sip:5550101@biloxi.example.com"

/** The number the second call dials. */
export const SECOND = "sip:5550102@biloxi.example.com"

/** Each party's talk from its leg's answer, and the system's toward it restating the other's. */
const talksOf = (answered: string, acked: string): ReadonlyArray<Talk> => {
  const whole = [{ fromMs: 0, untilMs: TALK_MS - 20 }]
  return [
    { leg: "A", sender: "peer", step: answered, ssrc: 1, spurts: whole },
    { leg: "A", sender: "sut", step: answered, ssrc: 3, spurts: whole },
    { leg: "B", sender: "peer", step: acked, ssrc: 2, spurts: whole },
    { leg: "B", sender: "sut", step: acked, ssrc: 4, spurts: whole }
  ]
}

/** The call to `callee` that the party on `by` hangs up. */
const basicCall = (title: string, note: string, callee: string, by: Leg): CallCell => {
  const descriptions = new Descriptions()
  const flow = new CallFlow()
  const { reached } = dial(flow, descriptions.of("caller", { version: 1, direction: "sendrecv" }), {}, callee)
  const ringing = provisional(flow, { from: reached, ms: 20 }, 180)
  const call = answer(flow, { from: ringing.sent, ms: 40 }, descriptions.of("callee", { version: 1, direction: "sendrecv" }))
  hangUp(flow, { from: by === "A" ? call.answered : call.acked, ms: BYE_AFTER_MS }, by)
  return { title, note, flow, descriptions, talks: talksOf(call.answered, call.acked), callee }
}

export default [
  cellOf(basicCall("caller hangs up", "a basic call to the first number, which Alice ends with her BYE", FIRST, "A")),
  cellOf(basicCall("called party hangs up", "a basic call to the second number, which the called party ends with its BYE", SECOND, "B"))
]
