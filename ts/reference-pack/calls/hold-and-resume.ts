/**
 * A hold and a resume (RFC 3264 §8.4): Alice calls Bob, who rings and answers, and both talk;
 * Alice holds the call with a re-INVITE offering `sendonly`, which Bob answers `recvonly`; she
 * resumes it with a re-INVITE offering `sendrecv`, answered `sendrecv`; both talk on; she hangs
 * up. Each party's descriptions count their session's version 1, 2, 3 (§8). Each re-INVITE's
 * offer reaches Bob, and each answer Alice, stating the direction its sender stated: Bob is
 * told he is held and resumed.
 *
 * Who speaks when: each party talks without a pause for {@link TALK_MS} from its leg's answer,
 * across the hold. Alice is heard all along; Bob withholds what falls due while his leg's
 * direction is closed, from the hold reaching him to the resume reaching him, owed to no one,
 * and is heard before and after. The system's streams toward each party restate the other's
 * talk, the hold's gap not placed in them: informative, the `media-leg` line prints them.
 */
import { CallFlow } from "@sip/basic-case"
import { answer, cellOf, Descriptions, dial, hangUp, provisional, reoffer } from "./shared/call.ts"

/** How long each party talks, in ms: 100 packets. */
const TALK_MS = 2000

/**
 * How long after Bob's ACK Alice holds, in ms: off the 20 ms grid of Bob's packets, so the hold
 * reaches him between two of them.
 */
const HOLD_AFTER_MS = 610

/**
 * How long Alice keeps the call held, from the hold's ACK at Bob, in ms: the resume reaching him
 * between two of his packets, the few ms each re-INVITE takes to cross the system counted.
 */
const HELD_MS = 795

/** How long after the resume's ACK Alice hangs up, in ms. */
const BYE_AFTER_MS = 800

const descriptions = new Descriptions()
const flow = new CallFlow()
const { reached } = dial(flow, descriptions.of("caller", { version: 1, direction: "sendrecv" }))
const ringing = provisional(flow, { from: reached, ms: 20 }, 180)
const call = answer(flow, { from: ringing.sent, ms: 40 }, descriptions.of("callee", { version: 1, direction: "sendrecv" }))
const held = reoffer(
  flow,
  { from: call.acked, ms: HOLD_AFTER_MS },
  2,
  descriptions.of("caller", { version: 2, direction: "sendonly" }),
  descriptions.of("callee", { version: 2, direction: "recvonly" }),
  { offer: { direction: "sendonly" }, answer: { direction: "recvonly" } }
)
const resumed = reoffer(
  flow,
  { from: held.acked, ms: HELD_MS },
  3,
  descriptions.of("caller", { version: 3, direction: "sendrecv" }),
  descriptions.of("callee", { version: 3, direction: "sendrecv" }),
  { offer: { direction: "sendrecv" }, answer: { direction: "sendrecv" } }
)
hangUp(flow, { from: resumed.acked, ms: BYE_AFTER_MS })

const whole = [{ fromMs: 0, untilMs: TALK_MS - 20 }]

export default [
  cellOf({
    title: "hold and resume",
    note: "a call held with a sendonly re-INVITE and resumed with a sendrecv one, both parties talking across the hold",
    flow,
    descriptions,
    talks: [
      { leg: "A", sender: "peer", step: call.answered, ssrc: 1, spurts: whole },
      { leg: "A", sender: "sut", step: call.answered, ssrc: 3, spurts: whole },
      { leg: "B", sender: "peer", step: call.acked, ssrc: 2, spurts: whole },
      { leg: "B", sender: "sut", step: call.acked, ssrc: 4, spurts: whole }
    ]
  })
]
