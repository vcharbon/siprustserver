/**
 * A capture of one call through the element of `through-element.ts`, which
 * re-routes it once its first called side has failed: Alice calls Bob at a
 * number, the element sends her INVITE on to Bob, Bob does not take the call,
 * and the element sends it on to Carol, who rings and answers; Alice hangs up.
 * Bob either answers 503 (RFC 3261 §21.5.4), which the element acknowledges
 * (§17.1.1.3), or answers nothing at all, the element retransmitting its
 * INVITE on Timer A until Timer B fires (§17.1.1.2). The element keeps the
 * Call-ID on every hop, so the flows document holds one leg on three hops:
 * Alice's, Bob's and Carol's.
 */
import type { Flows } from "@sip/contracts"
import { doc, leg, request, response } from "../../../pipeline/test/fixtures.js"
import { ALICE, BOB, ELEMENT_CALLED_SIDE, ELEMENT_CALLER_SIDE, NUMERIC_BOB, sdp } from "./through-element.js"

/** Carol's socket (RFC 5737). */
export const CAROL = "192.0.2.3:5060"

/** Carol, dialled by number. */
export const NUMERIC_CAROL = "sip:+15555550102@chicago.example.com"

/** What Bob answers the element's INVITE with. */
export type BobAnswers = "503" | "nothing"

const CALL_ID = "alice-calls-bob-rerouted-to-carol"
const FROM = "sip:alice@atlanta.example.com"
const FROM_TAG = "alice-tag"

/** How long the element takes to send a message on, in ms. */
const TRANSIT_MS = 3

/** RFC 3261 §17.1.1.2 Timer B, 64·T1 with T1 at 500 ms. */
const TIMER_B_MS = 32_000

/** When Timer A has the element send its unanswered INVITE again, ms after the first: T1, doubling. */
const RETRANSMITTED_AFTER_MS = [500, 1_500, 3_500, 7_500, 15_500, 31_500]

/** The Via branches of the element's two INVITE client transactions. */
const BOB_BRANCH = "z9hG4bK-element-to-bob"
const CAROL_BRANCH = "z9hG4bK-element-to-carol"

/** Alice's offer and the element's answer on its caller-side address. */
const ALICE_OFFER = sdp("alice", ALICE, 49170)
const ELEMENT_ANSWER = sdp("element", ELEMENT_CALLER_SIDE, 40000)

/** The element's offer on its called-side address, to Bob and then to Carol, and Carol's answer. */
const ELEMENT_OFFER = sdp("element", ELEMENT_CALLED_SIDE, 40002)
const CAROL_ANSWER = sdp("carol", CAROL, 49174)

/** Bob's hop: the element's INVITE at `TRANSIT_MS`, and what Bob makes of it; the instant the attempt ended, ms. */
const bobSide = (answers: BobAnswers): { readonly msgs: ReadonlyArray<Flows.Msg>; readonly endedAt: number } => {
  const hop = 1
  const invite = (ts_ms: number) =>
    request({
      callId: CALL_ID,
      hop,
      seq: 1,
      method: "INVITE",
      src: ELEMENT_CALLED_SIDE,
      dst: BOB,
      ts_ms,
      ruri: NUMERIC_BOB,
      fromUri: FROM,
      fromTag: FROM_TAG,
      branch: BOB_BRANCH,
      body: { contentType: "application/sdp", text: ELEMENT_OFFER }
    })
  if (answers === "nothing") {
    return {
      msgs: [invite(TRANSIT_MS), ...RETRANSMITTED_AFTER_MS.map((after) => ({ ...invite(TRANSIT_MS + after), retx: true }))],
      endedAt: TRANSIT_MS + TIMER_B_MS
    }
  }
  const answer = { callId: CALL_ID, hop, seq: 1, fromUri: FROM, toUri: NUMERIC_BOB, fromTag: FROM_TAG, branch: BOB_BRANCH }
  return {
    msgs: [
      invite(TRANSIT_MS),
      response({ ...answer, status: 100, reason: "Trying", cseqMethod: "INVITE", src: BOB, dst: ELEMENT_CALLED_SIDE, ts_ms: TRANSIT_MS + 1 }),
      response({
        ...answer,
        toTag: "bob-tag",
        status: 503,
        reason: "Service Unavailable",
        cseqMethod: "INVITE",
        src: BOB,
        dst: ELEMENT_CALLED_SIDE,
        ts_ms: 100
      }),
      request({
        callId: CALL_ID,
        hop,
        seq: 1,
        method: "ACK",
        src: ELEMENT_CALLED_SIDE,
        dst: BOB,
        ts_ms: 100 + TRANSIT_MS,
        ruri: NUMERIC_BOB,
        fromUri: FROM,
        fromTag: FROM_TAG,
        toTag: "bob-tag",
        branch: BOB_BRANCH
      })
    ],
    endedAt: 100
  }
}

/** One side of the call Carol answers: its hop, its request sender and receiver, its Request-URI and To, its INVITE's branch where it states one. */
interface AnsweredSide {
  readonly hop: number
  readonly sender: string
  readonly receiver: string
  readonly uri: string
  readonly branch?: string
  readonly offer: string
  readonly answer: string
}

/**
 * The messages of `side`: the INVITE carrying its offer at `invitedAt` with its
 * 100, then its answer and the rest offset from Carol's own instants, counted
 * from `carolAt`, by `requestLag` for the requests and `responseLag` for the
 * responses.
 */
const answeredSide = (side: AnsweredSide, invitedAt: number, carolAt: number, requestLag: number, responseLag: number): ReadonlyArray<Flows.Msg> => {
  const { hop, sender, receiver, uri } = side
  const call = { callId: CALL_ID, hop, fromUri: FROM, ruri: uri, fromTag: FROM_TAG }
  const trying = { callId: CALL_ID, hop, fromUri: FROM, toUri: uri, fromTag: FROM_TAG, ...(side.branch === undefined ? {} : { branch: side.branch }) }
  const answer = { ...trying, toTag: "carol-tag" }
  return [
    request({ ...call, ...(side.branch === undefined ? {} : { branch: side.branch }), seq: 1, method: "INVITE", src: sender, dst: receiver, ts_ms: invitedAt, body: { contentType: "application/sdp", text: side.offer } }),
    response({ ...trying, seq: 1, status: 100, reason: "Trying", cseqMethod: "INVITE", src: receiver, dst: sender, ts_ms: invitedAt + 1 }),
    response({ ...answer, seq: 1, status: 180, reason: "Ringing", cseqMethod: "INVITE", src: receiver, dst: sender, ts_ms: carolAt + 190 + responseLag }),
    response({ ...answer, seq: 1, status: 200, reason: "OK", cseqMethod: "INVITE", src: receiver, dst: sender, ts_ms: carolAt + 900 + responseLag, sdp: side.answer }),
    request({ ...call, toTag: "carol-tag", seq: 1, method: "ACK", src: sender, dst: receiver, ts_ms: carolAt + 910 + requestLag }),
    request({ ...call, toTag: "carol-tag", seq: 2, method: "BYE", src: sender, dst: receiver, ts_ms: carolAt + 5_000 + requestLag }),
    response({ ...answer, seq: 2, status: 200, reason: "OK", cseqMethod: "BYE", src: receiver, dst: sender, ts_ms: carolAt + 5_010 + responseLag })
  ]
}

/** Alice's side: her offer, the element's answer on its caller-side address. */
const ALICE_SIDE: AnsweredSide = {
  hop: 0,
  sender: ALICE,
  receiver: ELEMENT_CALLER_SIDE,
  uri: NUMERIC_BOB,
  offer: ALICE_OFFER,
  answer: ELEMENT_ANSWER
}

/** Carol's side: the element's offer on its called-side address, Carol's answer. */
const CAROL_SIDE: AnsweredSide = {
  hop: 2,
  sender: ELEMENT_CALLED_SIDE,
  receiver: CAROL,
  uri: NUMERIC_CAROL,
  branch: CAROL_BRANCH,
  offer: ELEMENT_OFFER,
  answer: CAROL_ANSWER
}

/**
 * The call's flows document, Bob answering `answers`: Alice's side on hop 0,
 * Bob's on hop 1 and Carol's on hop 2, the element dialling Carol 10 ms after
 * Bob's attempt ended and relaying each message {@link TRANSIT_MS} later.
 */
export const reroutedThroughElementFlows = (answers: BobAnswers): Flows.FlowsDoc => {
  const bob = bobSide(answers)
  const carolAt = bob.endedAt + 10
  return doc(
    [
      {
        ...leg(CALL_ID, [{ a: ALICE, b: ELEMENT_CALLER_SIDE }, { a: ELEMENT_CALLED_SIDE, b: BOB }, { a: ELEMENT_CALLED_SIDE, b: CAROL }], [
          ...answeredSide(ALICE_SIDE, 0, carolAt, 0, TRANSIT_MS),
          ...bob.msgs,
          ...answeredSide(CAROL_SIDE, carolAt, carolAt, TRANSIT_MS, 0)
        ].sort((a, b) => a.ts_us - b.ts_us)),
        invite: { ruri: NUMERIC_BOB, from_uri: FROM, to_uri: NUMERIC_BOB, cseq: 1 }
      }
    ],
    [{ legs: [0] }]
  )
}
