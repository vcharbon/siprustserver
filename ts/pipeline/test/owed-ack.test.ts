/**
 * The ACK the system under test owes a 2xx its relayed re-INVITE took, where
 * the answerer ends the dialog before the far party's ACK of that 2xx came
 * and the capture holds none: the SUT ACKs it before answering the BYE (RFC
 * 3261 §13.2.2.4), bare where the far party's re-INVITE made the offer, carrying
 * an answer where the 2xx made it (RFC 3264 §4, §6). The case expects that ACK
 * on the answerer's leg between its BYE and the BYE's answer.
 */
import { Flow, type Flows } from "@sip/contracts"
import { describe, expect, it } from "vitest"
import { assemble } from "../src/assemble.js"
import { policyWith } from "../src/policy.js"
import {
  CALLEE_CALL_ID,
  CALLEE_URI,
  CALLER_CALL_ID,
  CALLER_URI,
  derivesOnePrefix,
  doc,
  leg,
  oneHop,
  plan,
  request,
  response,
  SOCKETS,
  sutSet
} from "./fixtures.js"

const { caller: CALLER, sut: SUT, callee: CALLEE } = SOCKETS

const sdp = (origin: string, port: number): string =>
  `v=0\r\no=${origin} IN IP4 10.0.0.9\r\ns=-\r\nc=IN IP4 10.0.0.9\r\nt=0 0\r\nm=audio ${port} RTP/AVP 8\r\n`

const CALLER_TAG = `from-${CALLER_CALL_ID}`
const SUT_A_TAG = "sut-tag"
const SUT_B_TAG = `from-${CALLEE_CALL_ID}`
const CALLEE_TAG = "callee-tag"

/**
 * An answered call across the SUT, then the callee's re-INVITE, relayed to the
 * caller, who answers 200, relayed back. The callee never ACKs it; the caller
 * BYEs `byeAfterMs` after her 200, the SUT answers and BYEs the callee. Where
 * `offered`, the callee's re-INVITE carries the offer and her 200 the answer;
 * otherwise her 200 makes the offer.
 */
const unackedReinviteFlows = (offered: boolean, byeAfterMs: number): Flows.FlowsDoc => {
  const reoffer = offered ? { body: { contentType: "application/sdp", text: sdp("- 7 2", 30002) } } : {}
  const hers = offered ? sdp("- 1 2", 40002) : sdp("- 1 2", 40004)
  const bye = 5_050 + byeAfterMs
  const toCaller = { fromUri: CALLEE_URI, ruri: CALLER_URI, fromTag: SUT_A_TAG, toTag: CALLER_TAG }
  const fromCaller = { fromUri: CALLEE_URI, toUri: CALLER_URI, fromTag: SUT_A_TAG, toTag: CALLER_TAG }
  const fromCallee = { fromUri: CALLEE_URI, ruri: CALLER_URI, fromTag: CALLEE_TAG, toTag: SUT_B_TAG }
  const toCallee = { fromUri: CALLEE_URI, toUri: CALLER_URI, fromTag: CALLEE_TAG, toTag: SUT_B_TAG }
  return doc(
    [
      leg(CALLER_CALL_ID, oneHop(CALLER, SUT), [
        request({ callId: CALLER_CALL_ID, seq: 1, method: "INVITE", src: CALLER, dst: SUT, ts_ms: 0, body: { contentType: "application/sdp", text: sdp("- 1 1", 40000) } }),
        response({ callId: CALLER_CALL_ID, seq: 1, status: 200, reason: "OK", cseqMethod: "INVITE", src: SUT, dst: CALLER, ts_ms: 1_000, toTag: SUT_A_TAG, sdp: sdp("- 7 1", 30000) }),
        request({ callId: CALLER_CALL_ID, seq: 1, method: "ACK", src: CALLER, dst: SUT, ts_ms: 1_005, toTag: SUT_A_TAG }),
        request({ callId: CALLER_CALL_ID, seq: 20, method: "INVITE", src: SUT, dst: CALLER, ts_ms: 5_002, ...toCaller, ...reoffer }),
        response({ callId: CALLER_CALL_ID, seq: 20, status: 200, reason: "OK", cseqMethod: "INVITE", src: CALLER, dst: SUT, ts_ms: 5_050, ...fromCaller, sdp: hers }),
        request({ callId: CALLER_CALL_ID, seq: 2, method: "BYE", src: CALLER, dst: SUT, ts_ms: bye, toTag: SUT_A_TAG }),
        response({ callId: CALLER_CALL_ID, seq: 2, status: 200, reason: "OK", cseqMethod: "BYE", src: SUT, dst: CALLER, ts_ms: bye + 2, toTag: SUT_A_TAG })
      ]),
      leg(CALLEE_CALL_ID, oneHop(SUT, CALLEE), [
        request({ callId: CALLEE_CALL_ID, seq: 1, method: "INVITE", src: SUT, dst: CALLEE, ts_ms: 10, body: { contentType: "application/sdp", text: sdp("- 1 1", 40000) } }),
        response({ callId: CALLEE_CALL_ID, seq: 1, status: 200, reason: "OK", cseqMethod: "INVITE", src: CALLEE, dst: SUT, ts_ms: 990, toTag: CALLEE_TAG, sdp: sdp("- 7 1", 30000) }),
        request({ callId: CALLEE_CALL_ID, seq: 1, method: "ACK", src: SUT, dst: CALLEE, ts_ms: 1_010, toTag: CALLEE_TAG }),
        request({ callId: CALLEE_CALL_ID, seq: 7, method: "INVITE", src: CALLEE, dst: SUT, ts_ms: 5_000, ...fromCallee, ...reoffer }),
        response({ callId: CALLEE_CALL_ID, seq: 7, status: 200, reason: "OK", cseqMethod: "INVITE", src: SUT, dst: CALLEE, ts_ms: 5_052, ...toCallee, sdp: hers }),
        request({ callId: CALLEE_CALL_ID, seq: 2, method: "BYE", src: SUT, dst: CALLEE, ts_ms: bye + 3, toTag: CALLEE_TAG }),
        response({ callId: CALLEE_CALL_ID, seq: 2, status: 200, reason: "OK", cseqMethod: "BYE", src: CALLEE, dst: SUT, ts_ms: bye + 5, toTag: CALLEE_TAG })
      ])
    ],
    [{ legs: [0, 1] }]
  )
}

/**
 * {@link unackedReinviteFlows}'s call, but the callee, who never ACKs her 200,
 * BYEs `byeAfterMs` after it: the SUT answers him and BYEs the caller. Where
 * `offered`, his re-INVITE carries the offer and her 200 the answer;
 * otherwise her 200 makes the offer.
 */
const calleeEndsFlows = (offered: boolean, byeAfterMs: number): Flows.FlowsDoc => {
  const bye = 5_050 + byeAfterMs
  const reoffer = offered ? { body: { contentType: "application/sdp", text: sdp("- 7 2", 30002) } } : {}
  const toCaller = { fromUri: CALLEE_URI, ruri: CALLER_URI, fromTag: SUT_A_TAG, toTag: CALLER_TAG }
  const fromCaller = { fromUri: CALLEE_URI, toUri: CALLER_URI, fromTag: SUT_A_TAG, toTag: CALLER_TAG }
  const fromCallee = { fromUri: CALLEE_URI, ruri: CALLER_URI, fromTag: CALLEE_TAG, toTag: SUT_B_TAG }
  const toCallee = { fromUri: CALLEE_URI, toUri: CALLER_URI, fromTag: CALLEE_TAG, toTag: SUT_B_TAG }
  const hers = offered ? sdp("- 1 2", 40002) : sdp("- 1 2", 40004)
  return doc(
    [
      leg(CALLER_CALL_ID, oneHop(CALLER, SUT), [
        request({ callId: CALLER_CALL_ID, seq: 1, method: "INVITE", src: CALLER, dst: SUT, ts_ms: 0, body: { contentType: "application/sdp", text: sdp("- 1 1", 40000) } }),
        response({ callId: CALLER_CALL_ID, seq: 1, status: 200, reason: "OK", cseqMethod: "INVITE", src: SUT, dst: CALLER, ts_ms: 1_000, toTag: SUT_A_TAG, sdp: sdp("- 7 1", 30000) }),
        request({ callId: CALLER_CALL_ID, seq: 1, method: "ACK", src: CALLER, dst: SUT, ts_ms: 1_005, toTag: SUT_A_TAG }),
        request({ callId: CALLER_CALL_ID, seq: 20, method: "INVITE", src: SUT, dst: CALLER, ts_ms: 5_002, ...toCaller, ...reoffer }),
        response({ callId: CALLER_CALL_ID, seq: 20, status: 200, reason: "OK", cseqMethod: "INVITE", src: CALLER, dst: SUT, ts_ms: 5_050, ...fromCaller, sdp: hers }),
        request({ callId: CALLER_CALL_ID, seq: 21, method: "BYE", src: SUT, dst: CALLER, ts_ms: bye + 3, ...toCaller }),
        response({ callId: CALLER_CALL_ID, seq: 21, status: 200, reason: "OK", cseqMethod: "BYE", src: CALLER, dst: SUT, ts_ms: bye + 5, ...fromCaller })
      ]),
      leg(CALLEE_CALL_ID, oneHop(SUT, CALLEE), [
        request({ callId: CALLEE_CALL_ID, seq: 1, method: "INVITE", src: SUT, dst: CALLEE, ts_ms: 10, body: { contentType: "application/sdp", text: sdp("- 1 1", 40000) } }),
        response({ callId: CALLEE_CALL_ID, seq: 1, status: 200, reason: "OK", cseqMethod: "INVITE", src: CALLEE, dst: SUT, ts_ms: 990, toTag: CALLEE_TAG, sdp: sdp("- 7 1", 30000) }),
        request({ callId: CALLEE_CALL_ID, seq: 1, method: "ACK", src: SUT, dst: CALLEE, ts_ms: 1_010, toTag: CALLEE_TAG }),
        request({ callId: CALLEE_CALL_ID, seq: 7, method: "INVITE", src: CALLEE, dst: SUT, ts_ms: 5_000, ...fromCallee, ...reoffer }),
        response({ callId: CALLEE_CALL_ID, seq: 7, status: 200, reason: "OK", cseqMethod: "INVITE", src: SUT, dst: CALLEE, ts_ms: 5_052, ...toCallee, sdp: hers }),
        request({ callId: CALLEE_CALL_ID, seq: 8, method: "BYE", src: CALLEE, dst: SUT, ts_ms: bye, ...fromCallee }),
        response({ callId: CALLEE_CALL_ID, seq: 8, status: 200, reason: "OK", cseqMethod: "BYE", src: SUT, dst: CALLEE, ts_ms: bye + 2, ...toCallee })
      ])
    ],
    [{ legs: [0, 1] }]
  )
}

/** The caller leg's steps from the last INVITE on, as method or status, op, and body expectation. */
const callerTail = (flows: Flows.FlowsDoc): ReadonlyArray<string> => {
  const { pivot } = assemble({
    flows,
    capture: "unacked-reinvite.pcap",
    spec: { id: "unacked-1", uac: { leg: 0, hop: 0 }, uas: [{ leg: 1, hop: 0 }], defects: [], cutLegs: [0, 1] },
    sut: sutSet(),
    plan: plan(),
    policy: policyWith({ derives: derivesOnePrefix })
  })
  const caller = pivot.legs[0]!.id
  const steps = pivot.flow.flatMap((n) => Flow.flowNodeSteps(n)).filter((s) => s.leg === caller)
  const from = steps.findLastIndex((s) => Flow.isRequest(s, "INVITE"))
  return steps.slice(from).map((s) => {
    const what = s.msg.method ?? `${s.msg.status} ${s.msg["cseq-method"]}`
    const body = s.msg.body !== undefined && "mode" in s.msg.body ? ` ${s.msg.body.mode}` : ""
    const auto = s.auto === true ? " auto" : ""
    return `${s.op} ${what}${auto}${body}`
  })
}

describe("the ACK the SUT owes the 2xx its relayed re-INVITE took, when the answerer BYEs first", () => {
  for (const byeAfterMs of [300, 700]) {
    it(`is expected bare between her BYE and its answer, ${byeAfterMs} ms after her answering 200`, () => {
      expect(callerTail(unackedReinviteFlows(true, byeAfterMs))).toEqual([
        "expect INVITE",
        "send 200 INVITE",
        "send BYE",
        "expect ACK auto absent",
        "expect 200 BYE absent"
      ])
    })

    it(`is expected carrying an answer, ${byeAfterMs} ms after her offering 200`, () => {
      expect(callerTail(unackedReinviteFlows(false, byeAfterMs))).toEqual([
        "expect INVITE absent",
        "send 200 INVITE",
        "send BYE",
        "expect ACK auto sdp-present",
        "expect 200 BYE absent"
      ])
    })
  }
})

describe("the ACK the SUT owes the 2xx its relayed re-INVITE took, when its own BYE ends that dialog", () => {
  for (const byeAfterMs of [300, 700]) {
    it(`is expected bare ahead of the BYE, ${byeAfterMs} ms after her answering 200`, () => {
      expect(callerTail(calleeEndsFlows(true, byeAfterMs))).toEqual([
        "expect INVITE",
        "send 200 INVITE",
        "expect ACK auto absent",
        "expect BYE absent",
        "send 200 BYE"
      ])
    })

    it(`is expected carrying an answer ahead of the BYE, ${byeAfterMs} ms after her offering 200`, () => {
      expect(callerTail(calleeEndsFlows(false, byeAfterMs))).toEqual([
        "expect INVITE absent",
        "send 200 INVITE",
        "expect ACK auto sdp-present",
        "expect BYE absent",
        "send 200 BYE"
      ])
    })
  }
})
