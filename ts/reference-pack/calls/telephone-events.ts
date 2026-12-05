/**
 * Telephone events both ways (RFC 4733): Alice calls Bob, each description binding payload type
 * 101 to `telephone-event/8000` beside PCMU, and the offer reaching Bob and the answer reaching
 * Alice each state that binding (§7.1.1); Bob rings and answers, both talk, each sends one event
 * in the middle of its talk, and Alice hangs up.
 *
 * Who speaks when: each party talks without a pause for {@link TALK_MS} from its leg's answer,
 * Alice's event {@link CALLER_EVENT_MS} into her talk and Bob's {@link CALLEE_EVENT_MS} into
 * his, each of {@link EVENT_PACKETS} packets, its three ends among them (§2.5.1.4); each hears
 * the other. The replay's player sends every event as digit 1 (`pivot-replay`
 * `media/script.rs` `EVENT_DIGIT`): the shape a capture keeps states no digit. The system's
 * streams toward each party restate the other's talk: informative, the `media-leg` line prints
 * them.
 */
import { CallFlow } from "@sip/basic-case"
import { answer, cellOf, Descriptions, dial, hangUp, provisional } from "./shared/call.ts"

/** How long each party talks, in ms: 50 packets. */
const TALK_MS = 1000

/** When Alice's event starts, in ms after her first packet. */
const CALLER_EVENT_MS = 300

/** When Bob's event starts, in ms after his first packet. */
const CALLEE_EVENT_MS = 600

/** How many packets each event takes, its three ends among them. */
const EVENT_PACKETS = 8

/** How long after Bob's ACK Alice hangs up, in ms. */
const BYE_AFTER_MS = 1200

const descriptions = new Descriptions()
const flow = new CallFlow()
const { reached } = dial(flow, descriptions.of("caller", { version: 1, direction: "sendrecv", events: true }), { events: true })
const ringing = provisional(flow, { from: reached, ms: 20 }, 180)
const call = answer(flow, { from: ringing.sent, ms: 40 }, descriptions.of("callee", { version: 1, direction: "sendrecv", events: true }), {
  events: true
})
hangUp(flow, { from: call.acked, ms: BYE_AFTER_MS })

const whole = [{ fromMs: 0, untilMs: TALK_MS - 20 }]
const callerEvents = [{ atMs: CALLER_EVENT_MS, packets: EVENT_PACKETS }]
const calleeEvents = [{ atMs: CALLEE_EVENT_MS, packets: EVENT_PACKETS }]

export default [
  cellOf({
    title: "telephone events both ways",
    note: "an answered call whose parties each send one RFC 4733 event amid their talk",
    flow,
    descriptions,
    talks: [
      { leg: "A", sender: "peer", step: call.answered, ssrc: 1, spurts: whole, events: callerEvents },
      { leg: "A", sender: "sut", step: call.answered, ssrc: 3, spurts: whole, events: calleeEvents },
      { leg: "B", sender: "peer", step: call.acked, ssrc: 2, spurts: whole, events: calleeEvents },
      { leg: "B", sender: "sut", step: call.acked, ssrc: 4, spurts: whole, events: callerEvents }
    ]
  })
]
