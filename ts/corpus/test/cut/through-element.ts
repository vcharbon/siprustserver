/**
 * A capture of one call through an element seen on two addresses, one per
 * side, that keeps the Call-ID: Alice calls Bob, the element takes her INVITE
 * on its caller-side address and sends it on to Bob from its called-side
 * address, Bob rings and answers, and Alice hangs up. The flows document holds
 * one leg on two hops, the caller's and the called side's. Bob is dialled by
 * name, or by number ({@link NUMERIC_BOB}).
 */
import type { Flows } from "@sip/contracts"
import { doc, leg, request, response } from "../../../pipeline/test/fixtures.js"

/** Alice's, the element's two and Bob's sockets (RFC 5737). */
export const ALICE = "192.0.2.1:5060"
export const ELEMENT_CALLER_SIDE = "192.0.2.10:5060"
export const ELEMENT_CALLED_SIDE = "192.0.2.20:5060"
export const BOB = "192.0.2.2:5060"

/** The element's two addresses, as a SUT statement names them. */
export const ELEMENT_ADDRESSES = ["192.0.2.10", "192.0.2.20"]

const CALL_ID = "alice-calls-bob-through-element"
const FROM = "sip:alice@atlanta.example.com"

/** Bob dialled by name. */
export const NAMED_BOB = "sip:bob@biloxi.example.com"

/** Bob dialled by number. */
export const NUMERIC_BOB = "sip:+15555550101@biloxi.example.com"

/** How long the element takes to send a message on, in ms. */
const TRANSIT_MS = 3

/**
 * One side's messages of the call to `bob` on `hop`, `sender` its request
 * sender: the requests `requestLag` ms after Alice sent them, the responses
 * but 100 Trying `responseLag` ms after Bob did.
 */
const side = (bob: string, hop: number, sender: string, receiver: string, requestLag: number, responseLag: number): ReadonlyArray<Flows.Msg> => {
  const call = { callId: CALL_ID, hop, fromUri: FROM, ruri: bob, fromTag: "alice-tag" }
  const trying = { callId: CALL_ID, hop, fromUri: FROM, toUri: bob, fromTag: "alice-tag" }
  const answer = { ...trying, toTag: "bob-tag" }
  return [
    request({ ...call, seq: 1, method: "INVITE", src: sender, dst: receiver, ts_ms: requestLag }),
    response({ ...trying, seq: 1, status: 100, reason: "Trying", cseqMethod: "INVITE", src: receiver, dst: sender, ts_ms: requestLag + 1 }),
    response({ ...answer, seq: 1, status: 180, reason: "Ringing", cseqMethod: "INVITE", src: receiver, dst: sender, ts_ms: 200 + responseLag }),
    response({ ...answer, seq: 1, status: 200, reason: "OK", cseqMethod: "INVITE", src: receiver, dst: sender, ts_ms: 1_000 + responseLag }),
    request({ ...call, toTag: "bob-tag", seq: 1, method: "ACK", src: sender, dst: receiver, ts_ms: 1_010 + requestLag }),
    request({ ...call, toTag: "bob-tag", seq: 2, method: "BYE", src: sender, dst: receiver, ts_ms: 5_000 + requestLag }),
    response({ ...answer, seq: 2, status: 200, reason: "OK", cseqMethod: "BYE", src: receiver, dst: sender, ts_ms: 5_010 + responseLag })
  ]
}

/**
 * The call's flows document, Bob's URI `bob`: Alice's side on hop 0, Bob's
 * side on hop 1, each message relayed {@link TRANSIT_MS} later.
 */
export const throughElementFlows = (bob: string = NAMED_BOB): Flows.FlowsDoc =>
  doc(
    [
      {
        ...leg(CALL_ID, [{ a: ALICE, b: ELEMENT_CALLER_SIDE }, { a: ELEMENT_CALLED_SIDE, b: BOB }], [
          ...side(bob, 0, ALICE, ELEMENT_CALLER_SIDE, 0, TRANSIT_MS),
          ...side(bob, 1, ELEMENT_CALLED_SIDE, BOB, TRANSIT_MS, 0)
        ].sort((a, b) => a.ts_us - b.ts_us)),
        invite: { ruri: bob, from_uri: FROM, to_uri: bob, cseq: 1 }
      }
    ],
    [{ legs: [0] }]
  )
