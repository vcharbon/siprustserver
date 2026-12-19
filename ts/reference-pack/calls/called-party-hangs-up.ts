/**
 * Calls the called party ends (RFC 3261 §15): Alice calls Bob, who rings and answers, both talk,
 * and Bob hangs up; his BYE crosses the system to Alice, who answers it 200. Then the same call
 * where Bob first offers again (RFC 3264 §8), a re-INVITE of his own whose offer reaches Alice and
 * whose answer reaches him, both stating `sendrecv`, before he hangs up. Each request of these
 * cells but the INVITE and its ACK is the called party's own: on a lane whose system takes the
 * called parties at an address of its own, Bob's BYE and re-INVITE go to that address and reach
 * Alice from the system's caller side.
 *
 * Who speaks when: each party talks {@link TALK_MS} from its leg's answer, Bob's re-INVITE
 * falling between two of his packets; the system's streams toward each party restate the other's
 * talk, informative. Every cell id starts with the file's name.
 */
import { CallFlow } from "@sip/basic-case"
import { answer, type CallCell, cellOf, Descriptions, dial, hangUp, provisional, reoffer, type Talk } from "./shared/call.ts"

/** How long each party talks, in ms: 30 packets. */
const TALK_MS = 600

/** How long after his ACK Bob offers again, in ms: off the 20 ms grid of his packets. */
const REOFFER_AFTER_MS = 310

/** How long after his ACK (or his re-INVITE's) Bob hangs up, in ms: past the end of each party's talk. */
const BYE_AFTER_MS = 700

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

/** Alice's call to Bob, answered: its flow, its descriptions and the steps of its answer. */
const answeredCall = () => {
  const descriptions = new Descriptions()
  const flow = new CallFlow()
  const { reached } = dial(flow, descriptions.of("caller", { version: 1, direction: "sendrecv" }))
  const ringing = provisional(flow, { from: reached, ms: 20 }, 180)
  const call = answer(flow, { from: ringing.sent, ms: 40 }, descriptions.of("callee", { version: 1, direction: "sendrecv" }))
  return { descriptions, flow, call }
}

/** Bob hangs up the answered call. */
const hungUp = (): CallCell => {
  const { descriptions, flow, call } = answeredCall()
  hangUp(flow, { from: call.acked, ms: BYE_AFTER_MS }, "B")
  return {
    title: "called party hangs up",
    note: "an answered call Bob ends: his BYE crosses the system to Alice, answered 200",
    flow,
    descriptions,
    talks: talksOf(call.answered, call.acked)
  }
}

/** Bob offers again on the answered call, then hangs up. */
const reofferedThenHungUp = (): CallCell => {
  const { descriptions, flow, call } = answeredCall()
  const again = reoffer(
    flow,
    { from: call.acked, ms: REOFFER_AFTER_MS },
    1,
    descriptions.of("callee", { version: 2, direction: "sendrecv" }),
    descriptions.of("caller", { version: 2, direction: "sendrecv" }),
    { offer: { direction: "sendrecv" }, answer: { direction: "sendrecv" } },
    "B"
  )
  hangUp(flow, { from: again.acked, ms: BYE_AFTER_MS - REOFFER_AFTER_MS }, "B")
  return {
    title: "called party hangs up after offering again",
    note: "an answered call where Bob sends a re-INVITE of his own, answered by Alice, then ends the call with his BYE",
    flow,
    descriptions,
    talks: talksOf(call.answered, call.acked)
  }
}

export default [cellOf(hungUp()), cellOf(reofferedThenHungUp())]
