/**
 * A charge is read back to a peer on the one datagram the audit names as its
 * offending message (leg and `seq`), never on another datagram of the same
 * call: an early-dialog BYE the SUT sent is not a provisional it relayed.
 */
import type { Bundle } from "@sip/contracts"
import { describe, expect, it } from "vitest"
import * as RfcInherit from "../src/rfc-inherit.js"

const SUT = "203.0.113.1:5060"
const CALLEE = "203.0.113.2:5080#ep0"
const CALLER_CALL = "a-1@pivot.invalid"
const CALLEE_CALL = "b-1@203.0.113.1"

/** One recorded datagram on `leg`, bodiless. */
const sip = (
  leg: string,
  seq: number,
  dir: Bundle.Dir,
  at_us: number,
  start: string,
  callId: string,
  cseq: string,
  extra = ""
): Bundle.RecordedMessage & { readonly leg: string } => ({
  leg,
  seq,
  dir,
  at_us,
  raw:
    `${start}\r\nVia: SIP/2.0/UDP 203.0.113.1:5060;branch=z9hG4bK-${leg}-${seq}\r\n` +
    `Call-ID: ${callId}\r\nCSeq: ${cseq}\r\n${extra}Content-Length: 0\r\n\r\n`
})

const RELIABLE = "Require: 100rel\r\n"

/**
 * The caller's INVITE relayed to the callee, the callee's bodiless reliable
 * 180 (no RSeq) relayed to the caller, then the callee's BYE on the early
 * dialog and the BYE the SUT sends the caller on it.
 */
const recording = [
  sip("A", 1, "out", 100, "INVITE sip:bob@203.0.113.1 SIP/2.0", CALLER_CALL, "1 INVITE"),
  sip("B", 1, "in", 5_000, "INVITE sip:bob@203.0.113.2 SIP/2.0", CALLEE_CALL, "1 INVITE"),
  sip("B", 2, "out", 390_000, "SIP/2.0 180 Ringing", CALLEE_CALL, "1 INVITE", RELIABLE),
  sip("A", 2, "in", 394_000, "SIP/2.0 180 Ringing", CALLER_CALL, "1 INVITE", RELIABLE),
  sip("B", 3, "out", 34_346_000, "BYE sip:203.0.113.1:5060 SIP/2.0", CALLEE_CALL, "2 BYE"),
  sip("A", 3, "in", 34_347_000, "BYE sip:alice@203.0.113.3 SIP/2.0", CALLER_CALL, "1 BYE")
]

/** What the audit wrote: the SUT's charge, and the peer's same-content finding on its own leg. */
const findings = (
  rule: string,
  detail: (party: string, callId: string) => string,
  sutAt: { readonly leg: string; readonly seq: number },
  peerAt: { readonly leg: string; readonly seq: number }
): [Bundle.RfcFinding, Bundle.RfcFinding] => [
  {
    rule,
    lane: SUT,
    detail: detail(SUT, CALLER_CALL),
    advisory: false,
    gating: true,
    charged: SUT,
    offending_message: sutAt
  },
  {
    rule,
    lane: CALLEE,
    detail: detail(CALLEE, CALLEE_CALL),
    advisory: false,
    gating: false,
    charged: CALLEE,
    actor: "uas1",
    offending_message: peerAt
  }
]

describe("a charge pinned to its offending message", () => {
  it("leaves the SUT's BYE on an early dialog charged, though it relayed the callee's bodiless 180 earlier", () => {
    const [charge, committed] = findings(
      "no-bye-outside-or-early-dialog",
      (party, callId) =>
        `${party}: Callee sent BYE on early dialog (callId ${callId}) — should use CANCEL or 4xx/5xx/6xx (RFC 3261 §15)`,
      { leg: "A", seq: 3 },
      { leg: "B", seq: 3 }
    )
    const got = RfcInherit.ruling([charge, committed], recording)
    expect(got.inherited).toEqual([])
    expect(got.charged).toEqual([charge])
  })

  it("reads the relayed bodiless 180 itself back to the callee that sent it first", () => {
    const [charge, committed] = findings(
      "reliable-1xx-headers",
      (party, callId) =>
        `${party}: Sent 180 response (callId ${callId}) carrying Require: 100rel and no RSeq — ` +
        `expected an RSeq naming the provisional the PRACK will acknowledge — RFC 3262 §7.1`,
      { leg: "A", seq: 2 },
      { leg: "B", seq: 2 }
    )
    const got = RfcInherit.ruling([charge, committed], recording)
    expect(got.inherited).toEqual([charge])
    expect(got.charged).toEqual([])
  })
})
