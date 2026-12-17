/**
 * The RFC charges a SUT carries from one leg to the other without a peer
 * finding of the same words: an unPRACKed reliable provisional where the
 * caller never PRACKed its relay, and a failure final whose To-tag mirrors the
 * callee's. Each is read off the recording alone, and each neighbour the SUT
 * composed stays charged.
 */
import type { Bundle } from "@sip/contracts"
import { describe, expect, it } from "vitest"
import * as RfcInherit from "../src/rfc-inherit.js"

const SUT = "192.0.2.1:5060"
const CALLER = "A-1@pivot.invalid"
const CALLEE = "b-1@192.0.2.1"

/** One recorded datagram, on the caller's leg `A` or the callee's `B`: `out` an actor sent it, `in` the SUT sent it to the actor. */
const sip = (dir: Bundle.Dir, at_us: number, start: string, rows: ReadonlyArray<string>): RfcInherit.LegMessage => ({
  leg: rows.includes(`Call-ID: ${CALLER}`) ? "A" : "B",
  seq: 1,
  dir,
  at_us,
  raw: `${start}\r\n${[...rows, "Content-Length: 0"].join("\r\n")}\r\n\r\n`
})

const via = (call: string) => `Via: SIP/2.0/UDP 192.0.2.9:5060;branch=z9hG4bK-${call === CALLER ? "a" : "b"}-1`

const invite = (dir: Bundle.Dir, at: number, call: string, cseq: number, extra: ReadonlyArray<string> = []) =>
  sip(dir, at, "INVITE sip:b@192.0.2.2 SIP/2.0", [
    via(call),
    "From: <sip:a@192.0.2.3>;tag=fa",
    "To: <sip:b@192.0.2.2>",
    `Call-ID: ${call}`,
    `CSeq: ${cseq} INVITE`,
    ...extra
  ])

const answer = (
  dir: Bundle.Dir,
  at: number,
  status: string,
  call: string,
  cseq: number,
  tag: string,
  extra: ReadonlyArray<string> = []
) =>
  sip(dir, at, `SIP/2.0 ${status}`, [
    via(call),
    "From: <sip:a@192.0.2.3>;tag=fa",
    `To: <sip:b@192.0.2.2>;tag=${tag}`,
    `Call-ID: ${call}`,
    `CSeq: ${cseq} INVITE`,
    ...extra
  ])

const prack = (at: number, rack: string) =>
  sip("out", at, "PRACK sip:b@192.0.2.2 SIP/2.0", [
    "Via: SIP/2.0/UDP 192.0.2.9:5060;branch=z9hG4bK-p-1",
    "From: <sip:a@192.0.2.3>;tag=fa",
    "To: <sip:b@192.0.2.2>;tag=ta",
    `Call-ID: ${CALLER}`,
    "CSeq: 2 PRACK",
    `RAck: ${rack}`
  ])

const charge = (rule: string, detail: string): Bundle.RfcFinding => ({
  rule,
  lane: "192.0.2.9:5060#ep1",
  detail: `${SUT}: ${detail}`,
  advisory: false,
  gating: true,
  charged: SUT
})

const reliable = (rseq: number) => ["Require: 100rel", `RSeq: ${rseq}`]

/** The SUT's charge on the callee leg: it took the callee's reliable 183 (RSeq 5) and never PRACKed it. */
const unacked = charge(
  "unacked-reliable-provisional",
  `Received reliable 1xx (status 183, RSeq=5, callId ${CALLEE}, CSeq 7) — UAC did not send a matching PRACK ` +
    `(RFC 3262 §4 / RFC3262-MUST-021)`
)

/**
 * The caller offers 100rel, the SUT relays the callee's reliable 183 to her
 * reliably under its own RSeq (9), and the call fails 486; `caller` holds what
 * the caller does in between, `relayed` the SUT's 183 toward her.
 */
const ringing = (
  { offer = ["Supported: 100rel"], relayed = reliable(9), caller = [] }: {
    offer?: ReadonlyArray<string>
    relayed?: ReadonlyArray<string>
    caller?: ReadonlyArray<RfcInherit.LegMessage>
  } = {}
): ReadonlyArray<RfcInherit.LegMessage> => [
  invite("out", 0, CALLER, 1, offer),
  invite("in", 10, CALLEE, 7, ["Supported: 100rel"]),
  answer("out", 100, "183 Session Progress", CALLEE, 7, "tb", reliable(5)),
  answer("in", 101, "183 Session Progress", CALLER, 1, "ta", relayed),
  answer("out", 600, "183 Session Progress", CALLEE, 7, "tb", reliable(5)),
  ...caller,
  answer("out", 2_000, "486 Busy Here", CALLEE, 7, "tb"),
  answer("in", 2_001, "486 Busy Here", CALLER, 1, "ta")
]

describe("an unPRACKed reliable provisional the caller never PRACKed", () => {
  it("is the caller's: the SUT relayed it reliably to a caller who offered 100rel and sent no PRACK", () => {
    const got = RfcInherit.ruling([unacked], ringing())
    expect(got.charged).toEqual([])
    expect(RfcInherit.rulesOf(got.inherited)).toEqual(["unacked-reliable-provisional"])
  })

  it("stays the SUT's where the caller PRACKed it and the SUT never carried the PRACK on", () => {
    const pracked = ringing({ caller: [prack(300, "9 1 INVITE")] })
    expect(RfcInherit.ruling([unacked], pracked).charged).toEqual([unacked])
  })

  it("stays the SUT's where it relayed the provisional unreliably", () => {
    expect(RfcInherit.ruling([unacked], ringing({ relayed: [] })).charged).toEqual([unacked])
  })

  it("stays the SUT's where the caller never offered 100rel: the SUT added it toward the callee", () => {
    expect(RfcInherit.ruling([unacked], ringing({ offer: [] })).charged).toEqual([unacked])
  })

  it("stays the SUT's where two early dialogs sent the same RSeq and it relayed only the first reliably", () => {
    const run = [
      invite("out", 0, CALLER, 1, ["Supported: 100rel"]),
      invite("in", 10, CALLEE, 7, ["Supported: 100rel"]),
      answer("out", 100, "183 Session Progress", CALLEE, 7, "tb1", reliable(5)),
      answer("in", 101, "183 Session Progress", CALLER, 1, "ta", reliable(9)),
      answer("out", 200, "183 Session Progress", CALLEE, 7, "tb2", reliable(5)),
      answer("out", 2_000, "486 Busy Here", CALLEE, 7, "tb2"),
      answer("in", 2_001, "486 Busy Here", CALLER, 1, "ta")
    ]
    expect(RfcInherit.ruling([unacked, unacked], run).charged).toEqual([unacked, unacked])
  })

  it("is the SUT's for an ended attempt's provisional it never relayed, the caller's for the next attempt's it did", () => {
    const next = "c-1@192.0.2.1"
    const run = [
      invite("out", 0, CALLER, 1, ["Supported: 100rel"]),
      invite("in", 10, CALLEE, 7, ["Supported: 100rel"]),
      answer("out", 100, "183 Session Progress", CALLEE, 7, "tb", reliable(5)),
      answer("out", 200, "486 Busy Here", CALLEE, 7, "tb"),
      invite("in", 210, next, 7, ["Supported: 100rel"]),
      answer("out", 300, "183 Session Progress", next, 7, "tc", reliable(1)),
      answer("in", 301, "183 Session Progress", CALLER, 1, "ta", reliable(9)),
      answer("out", 2_000, "486 Busy Here", next, 7, "tc"),
      answer("in", 2_001, "486 Busy Here", CALLER, 1, "ta")
    ]
    const relayedOne = charge(
      "unacked-reliable-provisional",
      `Received reliable 1xx (status 183, RSeq=1, callId ${next}, CSeq 7) — UAC did not send a matching PRACK ` +
        `(RFC 3262 §4 / RFC3262-MUST-021)`
    )
    const got = RfcInherit.ruling([unacked, relayedOne], run)
    expect({ charged: got.charged, inherited: got.inherited }).toEqual({ charged: [unacked], inherited: [relayedOne] })
  })
})

/** The SUT's charge on the caller leg: its failure final carries a tag none of its provisionals showed her. */
const flipped = (status: number, tags: ReadonlyArray<string>, final: string) =>
  charge(
    "tag-consistency",
    `UAS To-tag mismatch on ${status} (branch z9hG4bK-a-1): prior provisional(s) established tag(s) ` +
      `[${tags.join(", ")}] but the final carries "${final}" — RFC 3261 §17.2.1 / §12.1.1`
  )

describe("a failure final under the tag that mirrors the callee's final", () => {
  it("is carried where the callee's final rode a tag the SUT never showed the caller", () => {
    const run = [
      invite("out", 0, CALLER, 1),
      invite("in", 10, CALLEE, 7),
      answer("out", 100, "180 Ringing", CALLEE, 7, "f1"),
      answer("in", 101, "180 Ringing", CALLER, 1, "a1"),
      answer("out", 3_000, "180 Ringing", CALLEE, 7, "f2"),
      answer("out", 6_000, "500 Server Internal Error", CALLEE, 7, "f2"),
      answer("in", 6_001, "500 Server Internal Error", CALLER, 1, "a2")
    ]
    const got = RfcInherit.ruling([flipped(500, ["a1"], "a2")], run)
    expect(got.charged).toEqual([])
    expect(RfcInherit.rulesOf(got.inherited)).toEqual(["tag-consistency"])
  })

  it("is carried where the SUT mapped each of the callee's tags to one of its own, the status restated", () => {
    const run = [
      invite("out", 0, CALLER, 1),
      invite("in", 10, CALLEE, 7),
      answer("out", 100, "180 Ringing", CALLEE, 7, "f1"),
      answer("in", 101, "180 Ringing", CALLER, 1, "a1"),
      answer("out", 200, "180 Ringing", CALLEE, 7, "f2"),
      answer("in", 201, "180 Ringing", CALLER, 1, "a2"),
      answer("out", 300, "604 Does Not Exist Anywhere", CALLEE, 7, "f3"),
      answer("in", 301, "404 Not Found", CALLER, 1, "a3")
    ]
    const got = RfcInherit.ruling([flipped(404, ["a1", "a2"], "a3")], run)
    expect(got.charged).toEqual([])
  })

  it("stays the SUT's where the callee kept its tag and the SUT's final minted a fresh one", () => {
    const run = [
      invite("out", 0, CALLER, 1),
      invite("in", 10, CALLEE, 7),
      answer("out", 100, "180 Ringing", CALLEE, 7, "f1"),
      answer("in", 101, "180 Ringing", CALLER, 1, "a1"),
      answer("out", 300, "486 Busy Here", CALLEE, 7, "f1"),
      answer("in", 301, "486 Busy Here", CALLER, 1, "a2")
    ]
    const charged = flipped(486, ["a1"], "a2")
    expect(RfcInherit.ruling([charged], run).charged).toEqual([charged])
  })

  it("stays the SUT's where it showed a provisional of another status, the callee kept its tag and the final minted one", () => {
    const run = [
      invite("out", 0, CALLER, 1),
      invite("in", 10, CALLEE, 7),
      answer("out", 100, "183 Session Progress", CALLEE, 7, "f1"),
      answer("in", 101, "180 Ringing", CALLER, 1, "a1"),
      answer("out", 300, "486 Busy Here", CALLEE, 7, "f1"),
      answer("in", 301, "486 Busy Here", CALLER, 1, "a2")
    ]
    const charged = flipped(486, ["a1"], "a2")
    expect(RfcInherit.ruling([charged], run).charged).toEqual([charged])
  })

  it("stays the SUT's where an attempt failed unanswered, and the next one kept its tag while the final minted one", () => {
    const next = "c-1@192.0.2.1"
    const run = [
      invite("out", 0, CALLER, 1),
      invite("in", 10, CALLEE, 7),
      answer("out", 50, "503 Service Unavailable", CALLEE, 7, "f0"),
      invite("in", 60, next, 7),
      answer("out", 100, "180 Ringing", next, 7, "g1"),
      answer("in", 101, "180 Ringing", CALLER, 1, "a1"),
      answer("out", 300, "486 Busy Here", next, 7, "g1"),
      answer("in", 301, "486 Busy Here", CALLER, 1, "a2")
    ]
    const charged = flipped(486, ["a1"], "a2")
    expect(RfcInherit.ruling([charged], run).charged).toEqual([charged])
  })

  it("stays the SUT's where no callee final explains its tag", () => {
    const run = [
      invite("out", 0, CALLER, 1),
      invite("in", 10, CALLEE, 7),
      answer("out", 100, "180 Ringing", CALLEE, 7, "f1"),
      answer("in", 101, "180 Ringing", CALLER, 1, "a1"),
      answer("in", 301, "480 Temporarily Unavailable", CALLER, 1, "a2")
    ]
    const charged = flipped(480, ["a1"], "a2")
    expect(RfcInherit.ruling([charged], run).charged).toEqual([charged])
  })

  it("stays the SUT's on a 2xx, whatever the callee's tags", () => {
    const run = [
      invite("out", 0, CALLER, 1),
      invite("in", 10, CALLEE, 7),
      answer("out", 100, "180 Ringing", CALLEE, 7, "f1"),
      answer("in", 101, "180 Ringing", CALLER, 1, "a1"),
      answer("out", 300, "200 OK", CALLEE, 7, "f2"),
      answer("in", 301, "200 OK", CALLER, 1, "a2")
    ]
    const charged = flipped(200, ["a1"], "a2")
    expect(RfcInherit.ruling([charged], run).charged).toEqual([charged])
  })
})
