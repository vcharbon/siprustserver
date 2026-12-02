/**
 * A capture of one call through an element seen on two addresses, one per
 * side, that keeps the Call-ID: Alice calls Bob, the element takes her INVITE
 * on its caller-side address and sends it on to Bob from its called-side
 * address, Bob rings and answers, and Alice hangs up. Each side's INVITE
 * carries an SDP offer and its 200 the answer (RFC 3261 §13.2.1), the element
 * anchoring the media on its own address of each side. The flows document holds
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

/** A PCMU audio session description of `origin`'s, its media at `socket`'s address on `port`. */
export const sdp = (origin: string, socket: string, port: number): string => {
  const address = socket.split(":")[0]!
  return [
    "v=0",
    `o=${origin} 1 1 IN IP4 ${address}`,
    "s=-",
    `c=IN IP4 ${address}`,
    "t=0 0",
    `m=audio ${port} RTP/AVP 0`,
    "a=rtpmap:0 PCMU/8000",
    "a=sendrecv",
    ""
  ].join("\r\n")
}

/** One side's offer, in its INVITE, and answer, in its 200. */
interface Negotiation {
  readonly offer: string
  readonly answer: string
}

/** Alice's side: her offer, the element's answer on its caller-side address. */
const CALLER_SIDE: Negotiation = {
  offer: sdp("alice", ALICE, 49170),
  answer: sdp("element", ELEMENT_CALLER_SIDE, 40000)
}

/** Bob's side: the element's offer on its called-side address, Bob's answer. */
const CALLED_SIDE: Negotiation = {
  offer: sdp("element", ELEMENT_CALLED_SIDE, 40002),
  answer: sdp("bob", BOB, 49172)
}

/**
 * One side's messages of the call to `bob` on `hop`, `sender` its request
 * sender, negotiating `media`: the requests `requestLag` ms after Alice sent
 * them, the responses but 100 Trying `responseLag` ms after Bob did.
 */
const side = (
  bob: string,
  hop: number,
  sender: string,
  receiver: string,
  media: Negotiation,
  requestLag: number,
  responseLag: number
): ReadonlyArray<Flows.Msg> => {
  const call = { callId: CALL_ID, hop, fromUri: FROM, ruri: bob, fromTag: "alice-tag" }
  const trying = { callId: CALL_ID, hop, fromUri: FROM, toUri: bob, fromTag: "alice-tag" }
  const answer = { ...trying, toTag: "bob-tag" }
  return [
    request({ ...call, seq: 1, method: "INVITE", src: sender, dst: receiver, ts_ms: requestLag, body: { contentType: "application/sdp", text: media.offer } }),
    response({ ...trying, seq: 1, status: 100, reason: "Trying", cseqMethod: "INVITE", src: receiver, dst: sender, ts_ms: requestLag + 1 }),
    response({ ...answer, seq: 1, status: 180, reason: "Ringing", cseqMethod: "INVITE", src: receiver, dst: sender, ts_ms: 200 + responseLag }),
    response({ ...answer, seq: 1, status: 200, reason: "OK", cseqMethod: "INVITE", src: receiver, dst: sender, ts_ms: 1_000 + responseLag, sdp: media.answer }),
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
          ...side(bob, 0, ALICE, ELEMENT_CALLER_SIDE, CALLER_SIDE, 0, TRANSIT_MS),
          ...side(bob, 1, ELEMENT_CALLED_SIDE, BOB, CALLED_SIDE, TRANSIT_MS, 0)
        ].sort((a, b) => a.ts_us - b.ts_us)),
        invite: { ruri: bob, from_uri: FROM, to_uri: bob, cseq: 1 }
      }
    ],
    [{ legs: [0] }]
  )
