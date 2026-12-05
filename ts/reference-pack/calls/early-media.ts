/**
 * Media before the answer: Alice calls Bob, whose 183 Session Progress carries his answer (an
 * unreliable provisional, RFC 3261 §13.2.1), and Bob talks from it; he answers 200 with the same
 * description (§13.2.1: the answer is also in the 2xx), both talk, and Alice hangs up.
 *
 * Who speaks when: Bob talks without a pause for {@link CALLEE_TALK_MS} from his 183, about half
 * of it before his 200 ({@link EARLY_MS}) and half after; Alice talks for {@link CALLER_TALK_MS}
 * from the 200. The case is judged on a system that lets the called party's media cross before
 * the answer, where Alice hears all of Bob's talk, the part before the 200 included; no stream
 * can state the part a system withholding early media keeps from her. The system's streams
 * toward each party restate the other's talk: informative, the `media-leg` line prints them.
 */
import { CallFlow } from "@sip/basic-case"
import { answer, cellOf, Descriptions, dial, hangUp, provisional } from "./shared/call.ts"

/** How long after his 183 Bob answers 200, in ms: off the 20 ms grid of his packets, so the 200 leaves between two of them. */
const EARLY_MS = 1010

/** How long after Bob's ACK Alice hangs up, in ms. */
const BYE_AFTER_MS = 1200

/** How long Bob talks from his 183, in ms: 100 packets. */
const CALLEE_TALK_MS = 2000

/** How long Alice talks from the 200, in ms: 50 packets. */
const CALLER_TALK_MS = 1000

const descriptions = new Descriptions()
const flow = new CallFlow()
const { reached } = dial(flow, descriptions.of("caller", { version: 1, direction: "sendrecv" }))
const bobsAnswer = { version: 1, direction: "sendrecv" } as const
const progress = provisional(flow, { from: reached, ms: 20 }, 183, descriptions.of("callee", bobsAnswer))
const call = answer(flow, { from: progress.sent, ms: EARLY_MS }, descriptions.of("callee", bobsAnswer))
hangUp(flow, { from: call.acked, ms: BYE_AFTER_MS })

export default [
  cellOf({
    title: "early media, bob talks before he answers",
    note: "a 183 with the called party's answer, the called party talking before its 200 and after it",
    flow,
    descriptions,
    talks: [
      { leg: "B", sender: "peer", step: progress.sent, ssrc: 2, spurts: [{ fromMs: 0, untilMs: CALLEE_TALK_MS - 20 }] },
      { leg: "A", sender: "sut", step: progress.heard, ssrc: 4, spurts: [{ fromMs: 0, untilMs: CALLEE_TALK_MS - 20 }] },
      { leg: "A", sender: "peer", step: call.answered, ssrc: 1, spurts: [{ fromMs: 0, untilMs: CALLER_TALK_MS - 20 }] },
      { leg: "B", sender: "sut", step: call.acked, ssrc: 3, spurts: [{ fromMs: 0, untilMs: CALLER_TALK_MS - 20 }] }
    ]
  })
]
