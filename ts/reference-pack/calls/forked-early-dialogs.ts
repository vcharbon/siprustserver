/**
 * Forked early dialogs (RFC 3261 §13.2.2.4, §16.7): Alice calls Bob, whose side forks the INVITE.
 * The first fork rings (180, no description) on an early dialog of its own To-tag; the second
 * sends a 183 carrying an answer (an unreliable provisional, §13.2.1) on another; the first fork
 * answers 200 with its description, and the second fork's early dialog ends with the INVITE's
 * transaction, no final reaching the system from it, as the forking proxy cancelled it. Both
 * talk; Alice hangs up. No 18x asks for reliability: the forks ring as plain provisionals.
 *
 * Leg `B` is the called side as the system sees it: one INVITE out, the two forks back (`f1`,
 * `f2`). Leg `A` is the caller, who sees the forks under the tags the system mints for them
 * (`r1`, `r2`), and the 200 on the first's (`r1`). The second fork's description states an
 * address and port no endpoint holds, sent as written: media the system sent toward that fork
 * after the answer would reach nobody.
 *
 * Who speaks when: nobody before the answer; from it each party talks without a pause for
 * {@link TALK_MS}, and each hears the other. The system's streams toward each party restate the
 * other's talk: informative, the `media-leg` line prints them.
 */
import { CallFlow } from "@sip/basic-case"
import { answer, cellOf, Descriptions, dial, hangUp, provisional } from "./shared/call.ts"

/** How long after the first fork rings the second does, in ms. */
const SECOND_FORK_MS = 20

/** How long after the second fork rings the first answers, in ms. */
const ANSWER_MS = 300

/** How long after the answering fork's ACK Alice hangs up, in ms. */
const BYE_AFTER_MS = 1200

/** How long each party talks from the answer, in ms: 50 packets. */
const TALK_MS = 1000

const descriptions = new Descriptions()
const flow = new CallFlow()
const { reached } = dial(flow, descriptions.of("caller", { version: 1, direction: "sendrecv" }))
const first = provisional(flow, { from: reached, ms: 20, fork: "f1", relayed: "r1" }, 180)
const second = provisional(
  flow,
  { from: first.sent, ms: SECOND_FORK_MS, fork: "f2", relayed: "r2" },
  183,
  descriptions.unheld({ version: 1, direction: "sendrecv" })
)
const call = answer(
  flow,
  { from: second.sent, ms: ANSWER_MS, fork: "f1", relayed: "r1" },
  descriptions.of("callee", { version: 1, direction: "sendrecv" })
)
hangUp(flow, { from: call.acked, ms: BYE_AFTER_MS })

const whole = [{ fromMs: 0, untilMs: TALK_MS - 20 }]

export default [
  cellOf({
    title: "forked early dialogs, the ringing fork answers",
    note: "two early dialogs of one INVITE, a 180 on the first and a 183 with an answer on the second; the first answers",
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
