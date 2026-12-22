/**
 * The RFC charge read back to whoever authored it: a deviation the SUT only
 * transported is a peer's, and one it composed itself is not — the whole rule
 * being what it refuses.
 */
import type { Bundle } from "@sip/contracts"
import { Wire } from "@sip/contracts"
import { describe, expect, it } from "vitest"
import * as RfcInherit from "../src/rfc-inherit.js"

const OFFENDING = `v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nm=image 0 udptl\r\n`
const COMPOSED = `v=0\r\no=- 2 2 IN IP4 198.51.100.2\r\ns=-\r\nc=IN IP4 198.51.100.2\r\nm=image 0 udptl\r\n`

/** The first datagram of the SUT's own call's leg, and of the scripted peer's. */
const SUT_FIRST = { leg: "B", seq: 1 }
const PEER_FIRST = { leg: "A", seq: 1 }


/** What the audit wrote about one deviation. */
const finding = (over: Partial<Bundle.RfcFinding>): Bundle.RfcFinding => ({
  rule: "answer-stream-matches-offer",
  lane: "203.0.113.1:5080",
  detail:
    `Answered the offer on CSeq 1 re-typing 1 stream(s) — m=[0] offered "audio 4000 RTP/AVP", ` +
    `answered "image 0 udptl" (callId b-1@203.0.113.1); an answer keeps each stream's media type — RFC 3264 §6, §6.1`,
  advisory: false,
  gating: true,
  offending: 45,
  offending_message: SUT_FIRST,
  charged: "203.0.113.1:5080",
  ...over
})

/** The same deviation as the audit reported it against the scripted peer's own emission. */
const peer = (over: Partial<Bundle.RfcFinding> = {}): Bundle.RfcFinding =>
  finding({
    lane: "203.0.113.1:5060",
    detail:
      `Answered the offer on CSeq 6 re-typing 1 stream(s) — m=[0] offered "audio 4000 RTP/AVP", ` +
      `answered "image 0 udptl" (callId A-9@pivot.invalid); an answer keeps each stream's media type — RFC 3264 §6, §6.1`,
    gating: false,
    charged: "203.0.113.1:5060",
    actor: "ep0",
    offending_message: PEER_FIRST,
    ...over
  })

/**
 * The recording as the cell's files hold it: a datagram on the SUT's own call
 * (`b-…`) on leg `B`, any other on leg `A`, each leg numbered in the order
 * given. A response whose request the recording does not hold gets one, sent
 * the other way at the run's start and numbered after the leg's own
 * datagrams, so a scenario states the requests only where their time matters.
 */
const onLegs = (recording: ReadonlyArray<Bundle.RecordedMessage>): ReadonlyArray<RfcInherit.LegMessage> => {
  const seqs = new Map<string, number>()
  const next = (leg: string) => {
    const seq = (seqs.get(leg) ?? 0) + 1
    seqs.set(leg, seq)
    return seq
  }
  const rowOf = (m: Bundle.RecordedMessage, name: string) =>
    new RegExp(`\\r\\n${name}: ([^\\r]+)`).exec(Wire.headBodyOf(m).head)?.[1]
  const laid = recording.map((m) => {
    const leg = rowOf(m, "Call-ID")?.startsWith("b-") === true ? "B" : "A"
    return { ...m, leg, seq: next(leg) }
  })
  const asked = new Set(
    laid.filter((m) => !Wire.headBodyOf(m).head.startsWith("SIP/2.0 ")).map((m) => `${rowOf(m, "Call-ID")} ${rowOf(m, "CSeq")}`)
  )
  const requests = laid.flatMap((m): Array<RfcInherit.LegMessage> => {
    const callId = rowOf(m, "Call-ID")
    const cseq = rowOf(m, "CSeq")
    const key = `${callId} ${cseq}`
    if (!Wire.headBodyOf(m).head.startsWith("SIP/2.0 ") || callId === undefined || cseq === undefined || asked.has(key)) {
      return []
    }
    asked.add(key)
    return [{ ...request(m.dir === "in" ? "out" : "in", callId, cseq), seq: next(m.leg), leg: m.leg }]
  })
  return [...laid, ...requests]
}

/** The ruling over `recording` laid on its legs. */
const ruling = (
  findings: ReadonlyArray<Bundle.RfcFinding>,
  recording: ReadonlyArray<Bundle.RecordedMessage>
): RfcInherit.Ruling => RfcInherit.ruling(findings, onLegs(recording))

const message = (
  dir: Bundle.Dir,
  callId: string,
  cseq: number,
  body: string
): Bundle.RecordedMessage => ({
  seq: 1,
  dir,
  at_us: 0,
  raw:
    `SIP/2.0 200 OK\r\nCall-ID: ${callId}\r\nCSeq: ${cseq} INVITE\r\n` +
    `Content-Type: application/sdp\r\nContent-Length: ${body.length}\r\n\r\n${body}`
})

/** A bodiless request of the method `cseq` names, at the run's start. */
const request = (dir: Bundle.Dir, callId: string, cseq: string): Bundle.RecordedMessage => ({
  seq: 1,
  dir,
  at_us: 0,
  raw: `${cseq.split(" ")[1]} sip:x@192.0.2.2 SIP/2.0\r\nCall-ID: ${callId}\r\nCSeq: ${cseq}\r\nContent-Length: 0\r\n\r\n`
})

/** A bodiless response as a leg recorded it, stamped on the run clock. */
const response = (
  dir: Bundle.Dir,
  at_us: number,
  status: string,
  callId: string,
  cseq: string,
  branch: string
): Bundle.RecordedMessage => ({
  seq: 1,
  dir,
  at_us,
  raw:
    `SIP/2.0 ${status}\r\nVia: SIP/2.0/UDP 203.0.113.1:5060;branch=${branch}\r\n` +
    `Call-ID: ${callId}\r\nCSeq: ${cseq}\r\nContent-Length: 0\r\n\r\n`
})

/** What the audit wrote of a 421 with no Require, charged to the SUT's relay. */
const missing421 = (over: Partial<Bundle.RfcFinding> = {}): Bundle.RfcFinding =>
  finding({
    rule: "unsupported-extension-421",
    detail:
      `203.0.113.1:5080: Sent 421 response (callId b-1@203.0.113.1, branch z9hG4bK-B-1) lacks Require header ` +
      `listing required extensions — {Uas} RFC 3261 §21.4.15 / RFC3261-MUST-182`,
    offending: 7,
    ...over
  })

/** The same 421 as the audit reported it against the scripted peer's own emission. */
const peer421 = (over: Partial<Bundle.RfcFinding> = {}): Bundle.RfcFinding =>
  missing421({
    lane: "203.0.113.1:5060",
    detail:
      `203.0.113.1:5060: Sent 421 response (callId A-9@pivot.invalid, branch z9hG4bKf91b) lacks Require header ` +
      `listing required extensions — {Uas} RFC 3261 §21.4.15 / RFC3261-MUST-182`,
    gating: false,
    charged: "203.0.113.1:5060",
    actor: "ep0",
    offending: 5,
    offending_message: PEER_FIRST,
    ...over
  })



/** The peer put the body on the wire; the SUT handed the same bytes to the far leg. */
const relayed: ReadonlyArray<Bundle.RecordedMessage> = [
  message("out", "A-9@pivot.invalid", 6, OFFENDING),
  message("in", "b-1@203.0.113.1", 1, OFFENDING)
]

describe("the RFC charge read back to its author", () => {

  it("never reads a scripted party's own gating finding as inherited", () => {
    const own = peer({ gating: true })
    const got = ruling([own], relayed)
    expect(got.inherited).toEqual([])
    expect(got.charged).toEqual([own])
  })

  it("leaves a charge standing where the peer's deviation is a different one", () => {
    const other = peer({
      detail:
        `Answered the offer on CSeq 6 re-typing 1 stream(s) — m=[0] offered "audio 4000 RTP/AVP", ` +
        `answered "video 0 RTP/AVP" (callId A-9@pivot.invalid); an answer keeps each stream's media type — RFC 3264 §6, §6.1`
    })
    const got = ruling([finding({}), other], relayed)
    expect(got.inherited).toEqual([])
    expect(got.charged).toHaveLength(1)
  })

  it("leaves a charge standing on a body the SUT composed rather than carried", () => {
    const composed = [
      message("out", "A-9@pivot.invalid", 6, OFFENDING),
      message("in", "b-1@203.0.113.1", 1, COMPOSED)
    ]
    const got = ruling([finding({}), peer()], composed)
    expect(got.inherited).toEqual([])
    expect(got.charged).toHaveLength(1)
  })

  it("reads the datagram the charge names alone: the peer's bytes on another datagram of the leg prove nothing", () => {
    const elsewhere = [
      message("out", "A-9@pivot.invalid", 6, OFFENDING),
      message("in", "b-1@203.0.113.1", 1, OFFENDING),
      message("in", "b-1@203.0.113.1", 4, COMPOSED)
    ]
    const later = finding({ offending_message: { leg: "B", seq: 2 } })
    expect(ruling([later, peer()], elsewhere).charged).toEqual([later])
  })
})

/** A peer's second description under another session's `o=`: its own break of RFC 3264 §8. */
const SWITCHED = `v=0\r\no=- 9 1 IN IP4 198.51.100.9\r\ns=-\r\nm=audio 4000 RTP/AVP 0\r\n`

/** What the audit wrote of an `o=` that leaves the session, sent by `party` on `callId`. */
const originBreak = (party: string, callId: string, cseq: number, prior: string): string =>
  `${party}: Sent "o=- 9 1 IN IP4 198.51.100.9" after "${prior}" on the same dialog ` +
  `(callId ${callId}, CSeq ${cseq}) — it describes a different session — a later description ` +
  `keeps the o= identity (username, sess-id, nettype, addrtype, address) and moves only ` +
  `sess-version — RFC 4566 §5.2 / RFC 3264 §8`

describe("an sdp-origin-continuity charge on a relayed description", () => {
  const ours = (prior: string) =>
    finding({
      rule: "sdp-origin-continuity",
      detail: originBreak("203.0.113.1:5080", "b-1@203.0.113.1", 2, prior)
    })
  const theirs = peer({
    rule: "sdp-origin-continuity",
    detail: originBreak("203.0.113.1:5060", "A-9@pivot.invalid", 7, "o=- 1 1 IN IP4 198.51.100.1")
  })
  const carried = [message("out", "A-9@pivot.invalid", 7, SWITCHED), message("in", "b-1@203.0.113.1", 2, SWITCHED)]

  it("keeps a switch away from a session the SUT itself described charged", () => {
    const got = ruling([ours("o=- 2 2 IN IP4 198.51.100.2"), theirs], carried)
    expect(got.inherited).toEqual([])
    expect(got.charged).toHaveLength(1)
  })
})

/**
 * A peer's answer relayed under the `o=` line the SUT keeps on its own leg
 * (RFC 3264 §8): the rest of the description is the peer's, line for line.
 */
describe("an answer-direction-matches-offer charge on an answer whose o= line the SUT re-originated", () => {
  const ANSWER = `v=0\r\no=- 5 5 IN IP4 198.51.100.1\r\ns=-\r\nc=IN IP4 198.51.100.1\r\nt=0 0\r\n` +
    `m=audio 4000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\na=ptime:20\r\n`
  const REORIGINATED = ANSWER.replace("o=- 5 5", "o=- 5 6")
  const invalid = (party: string, callId: string) =>
    `${party}: Answer direction invalid for the offer's at 1 stream position(s) — m=[0] answer 'sendrecv' invalid ` +
    `for offer 'sendonly' (callId ${callId}, CSeq 1) — RFC 3264 §6.1 / RFC3264-MUST-023`
  const charge = finding({ rule: "answer-direction-matches-offer", detail: invalid("203.0.113.1:5080", "b-1@203.0.113.1") })
  const committed = peer({ rule: "answer-direction-matches-offer", detail: invalid("203.0.113.1:5060", "A-9@pivot.invalid") })

  it("leaves standing an answer the SUT composed to a re-INVITE it absorbed, from a description the peer sent before it", () => {
    const absorbed = [
      { ...request("in", "A-9@pivot.invalid", "1 INVITE"), at_us: 1_000 },
      { ...message("out", "A-9@pivot.invalid", 1, ANSWER), at_us: 1_269_000 },
      { ...request("out", "b-1@203.0.113.1", "2 INVITE"), at_us: 62_195_000 },
      { ...message("in", "b-1@203.0.113.1", 2, REORIGINATED), at_us: 62_378_000 }
    ]
    const onReinvite = { ...charge, offending_message: { leg: "B", seq: 2 } }
    const theirs = { ...committed, offending_message: { leg: "A", seq: 2 } }
    expect(ruling([onReinvite, theirs], absorbed).charged).toEqual([onReinvite])
  })
})

describe("a bodiless response the SUT relays after a peer emitted it", () => {
  const peerFirst = (status: string, cseqIn = "1 INVITE", cseqOut = "6 INVITE") => [
    response("out", 1_423_000, status, "A-9@pivot.invalid", cseqOut, "z9hG4bKf91b"),
    response("in", 1_427_000, status, "b-1@203.0.113.1", cseqIn, "z9hG4bK-B-1")
  ]

  it("never reads the SUT's own 100 Trying as relayed: a 100 is hop by hop, a peer's from an earlier transaction too", () => {
    const emptyRport = (party: string, callId: string) =>
      `${party}: response 100 to INVITE (callId ${callId}) keeps an empty rport parameter — RFC 3581 §4`
    const ours = missing421({ rule: "rport-echo", detail: emptyRport("203.0.113.1:5080", "b-1@203.0.113.1"), offending_message: { leg: "B", seq: 2 } })
    const theirs = peer421({ rule: "rport-echo", detail: emptyRport("203.0.113.1:5060", "A-9@pivot.invalid"), offending_message: { leg: "A", seq: 2 } })
    const hopByHop = [
      { ...request("in", "A-9@pivot.invalid", "6 INVITE"), at_us: 1_000_000 },
      response("out", 1_001_000, "100 Trying", "A-9@pivot.invalid", "6 INVITE", "z9hG4bKf91b"),
      { ...request("out", "b-1@203.0.113.1", "1 INVITE"), at_us: 61_000_000 },
      response("in", 61_001_000, "100 Trying", "b-1@203.0.113.1", "1 INVITE", "z9hG4bK-B-1")
    ]
    expect(ruling([ours, theirs], hopByHop).charged).toEqual([ours])
  })

  it("leaves a 421 standing where the SUT's precedes the peer's: nothing to inherit from", () => {
    const sutFirst = [
      response("in", 1_423_000, "421 Extension Required", "b-1@203.0.113.1", "1 INVITE", "z9hG4bK-B-1"),
      response("out", 1_427_000, "421 Extension Required", "A-9@pivot.invalid", "6 INVITE", "z9hG4bKf91b")
    ]
    const got = ruling([missing421(), peer421()], sutFirst)
    expect(got.inherited).toEqual([])
    expect(got.charged).toHaveLength(1)
  })

  it("never reads a peer response on the SUT's own Call-ID as the relayed one", () => {
    const sameCall = [
      response("out", 1_423_000, "421 Extension Required", "b-1@203.0.113.1", "6 INVITE", "z9hG4bKf91b"),
      response("in", 1_427_000, "421 Extension Required", "b-1@203.0.113.1", "1 INVITE", "z9hG4bK-B-1")
    ]
    const its = peer421({
      detail:
        `203.0.113.1:5080: Sent 421 response (callId b-1@203.0.113.1, branch z9hG4bKf91b) lacks Require header ` +
        `listing required extensions — {Uas} RFC 3261 §21.4.15 / RFC3261-MUST-182`,
      offending_message: SUT_FIRST
    })
    const charge = missing421({ offending_message: { leg: "B", seq: 2 } })
    expect(ruling([charge, its], sameCall).charged).toEqual([charge])
  })

  it("leaves a 421 standing where the peer's response carries another status code", () => {
    const other = [
      response("out", 1_423_000, "420 Bad Extension", "A-9@pivot.invalid", "6 INVITE", "z9hG4bKf91b"),
      response("in", 1_427_000, "421 Extension Required", "b-1@203.0.113.1", "1 INVITE", "z9hG4bK-B-1")
    ]
    expect(ruling([missing421(), peer421()], other).charged).toHaveLength(1)
  })

  it("leaves a 421 standing where the peer's response answers another method", () => {
    const other = peerFirst("421 Extension Required", "1 INVITE", "6 UPDATE")
    expect(ruling([missing421(), peer421()], other).charged).toHaveLength(1)
  })
})
