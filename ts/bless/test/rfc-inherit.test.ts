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

/** The party a detail opens on: the SUT on its own leg's call, the scripted peer on the peer's. */
const partyOf = (callId: string): string => (callId.startsWith("b-") ? "203.0.113.1:5080" : "203.0.113.1:5060")

/** What the audit wrote about one deviation. */
const finding = (over: Partial<Bundle.RfcFinding>): Bundle.RfcFinding => ({
  rule: "answer-media-type-matches-offer",
  lane: "203.0.113.1:5080",
  detail:
    `Answer media type does not match the offer's at 1 stream position(s) — ` +
    `m=[0] offered 'audio', answered 'image' (callId b-1@203.0.113.1, CSeq 1) — RFC 3264 §6.1`,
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
      `Answer media type does not match the offer's at 1 stream position(s) — ` +
      `m=[0] offered 'audio', answered 'image' (callId A-9@pivot.invalid, CSeq 6) — RFC 3264 §6.1`,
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

/** What the audit wrote of a 415 with no Accept, charged to the SUT's relay. */
const missing415 = (over: Partial<Bundle.RfcFinding> = {}): Bundle.RfcFinding =>
  finding({
    rule: "unsupported-415-accepts",
    detail:
      `203.0.113.1:5080: Sent 415 response (callId b-1@203.0.113.1, branch z9hG4bK-B-3) carries no Accept / ` +
      `Accept-Encoding / Accept-Language header — {Uas} RFC 3261 §8.2.3 / RFC3261-MUST-036`,
    offending: 42,
    ...over
  })

/** The same 415 as the audit reported it against the scripted peer's own emission. */
const peer415 = (over: Partial<Bundle.RfcFinding> = {}): Bundle.RfcFinding =>
  missing415({
    lane: "203.0.113.1:5060",
    detail:
      `203.0.113.1:5060: Sent 415 response (callId A-9@pivot.invalid, branch z9hG4bKb78b) carries no Accept / ` +
      `Accept-Encoding / Accept-Language header — {Uas} RFC 3261 §8.2.3 / RFC3261-MUST-036`,
    gating: false,
    charged: "203.0.113.1:5060",
    actor: "ep0",
    offending: 39,
    offending_message: PEER_FIRST,
    ...over
  })

/** The peer put the body on the wire; the SUT handed the same bytes to the far leg. */
const relayed: ReadonlyArray<Bundle.RecordedMessage> = [
  message("out", "A-9@pivot.invalid", 6, OFFENDING),
  message("in", "b-1@203.0.113.1", 1, OFFENDING)
]

describe("the RFC charge read back to its author", () => {
  it("reads a charge back to the peer that committed it and relayed the bytes", () => {
    const got = ruling([finding({}), peer()], relayed)
    expect(RfcInherit.rulesOf(got.inherited)).toEqual(["answer-media-type-matches-offer"])
    expect(got.charged).toEqual([])
  })

  /**
   * A relayed body that is not UTF-8 is recorded as `head` + `body_b64`; the
   * reader compares the bytes both lines carry, in whichever arm they came.
   */
  it("reads a charge back to the peer over bodies recorded as bytes", () => {
    const blob = Buffer.from([0x00, 0x01, 0x02, 0xff, 0xfe, 0x80, 0x00])
    const head = (callId: string, cseq: number): string =>
      `SIP/2.0 200 OK\r\nCall-ID: ${callId}\r\nCSeq: ${cseq} INVITE\r\n` +
      `Content-Type: application/vnd.example.blob\r\nContent-Length: ${blob.length}\r\n\r\n`
    const bytes = (dir: Bundle.Dir, callId: string, cseq: number, body: Buffer): Bundle.RecordedMessage =>
      ({ seq: 1, dir, at_us: 0, head: head(callId, cseq), body_b64: body.toString("base64") }) as Bundle.RecordedMessage
    const relayedBytes = [bytes("out", "A-9@pivot.invalid", 6, blob), bytes("in", "b-1@203.0.113.1", 1, blob)]
    expect(ruling([finding({}), peer()], relayedBytes).charged).toEqual([])
    const other = Buffer.from([0x00, 0x01, 0x02, 0xff, 0xfe, 0x80, 0x01])
    const composedBytes = [bytes("out", "A-9@pivot.invalid", 6, blob), bytes("in", "b-1@203.0.113.1", 1, other)]
    expect(ruling([finding({}), peer()], composedBytes).charged).toHaveLength(1)
    const mixed = [message("out", "A-9@pivot.invalid", 6, OFFENDING), bytes("in", "b-1@203.0.113.1", 1, Buffer.from(OFFENDING, "utf8"))]
    expect(ruling([finding({}), peer()], mixed).charged, "a text line and a bytes line of one body match").toEqual([])
  })

  it("never reads a scripted party's own gating finding as inherited", () => {
    const own = peer({ gating: true })
    const got = ruling([own], relayed)
    expect(got.inherited).toEqual([])
    expect(got.charged).toEqual([own])
  })

  it("leaves a charge no peer committed standing, whatever the SUT relayed", () => {
    const got = ruling([finding({})], relayed)
    expect(got.inherited).toEqual([])
    expect(got.charged).toHaveLength(1)
  })

  it("leaves a charge standing where the peer's deviation is a different one", () => {
    const other = peer({
      detail:
        `Answer media type does not match the offer's at 1 stream position(s) — ` +
        `m=[0] offered 'audio', answered 'video' (callId A-9@pivot.invalid, CSeq 6) — RFC 3264 §6.1`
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

  it("leaves a charge that names no offending message standing", () => {
    const { offending_message: _, ...unnamed } = finding({})
    expect(ruling([unnamed, peer()], relayed).charged).toEqual([unnamed])
    const absent = finding({ offending_message: { leg: "B", seq: 9 } })
    expect(ruling([absent, peer()], relayed).charged, "one the recording does not hold").toEqual([absent])
  })

  it("never reads an empty body as a body the SUT carried", () => {
    const bodiless = [
      { ...message("out", "A-9@pivot.invalid", 6, ""), raw: "SIP/2.0 100 Trying\r\n\r\n" },
      { ...message("in", "b-1@203.0.113.1", 1, ""), raw: "SIP/2.0 100 Trying\r\nCall-ID: b-1@203.0.113.1\r\nCSeq: 1 INVITE\r\n\r\n" }
    ]
    expect(ruling([finding({}), peer()], bodiless).charged).toHaveLength(1)
  })

  it("rules on gating charges alone: an advisory finding is already recorded", () => {
    const advisory = finding({ advisory: true, gating: false })
    const got = ruling([advisory, peer()], relayed)
    expect(got.inherited).toEqual([])
    expect(got.charged).toEqual([])
  })

  it("carries the findings the document attributes to a party, apart from the charges", () => {
    const attributed = finding({ gating: false, cancelled_by: "relayed: …", caused_by: "uac1" })
    const got = ruling([attributed, finding({}), peer()], relayed)
    expect(got.relayed).toEqual([attributed])
    expect(RfcInherit.rulesOf(got.inherited)).toEqual(["answer-media-type-matches-offer"])
  })

  it("says nothing at all about a cell no fabric audited", () => {
    expect(RfcInherit.findingsOf(undefined)).toEqual([])
    expect(RfcInherit.findingsOf({ status: "not-audited", reason: "no fabric" })).toEqual([])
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

  it("reads the copy of a peer's own origin break, carried byte for byte, back to the peer", () => {
    const got = ruling([ours("o=- 1 1 IN IP4 198.51.100.1"), theirs], carried)
    expect(RfcInherit.rulesOf(got.inherited)).toEqual(["sdp-origin-continuity"])
    expect(got.charged).toEqual([])
  })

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
describe("a direction-pair-valid charge on an answer whose o= line the SUT re-originated", () => {
  const ANSWER = `v=0\r\no=- 5 5 IN IP4 198.51.100.1\r\ns=-\r\nc=IN IP4 198.51.100.1\r\nt=0 0\r\n` +
    `m=audio 4000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\na=ptime:20\r\n`
  const REORIGINATED = ANSWER.replace("o=- 5 5", "o=- 5 6")
  const invalid = (party: string, callId: string) =>
    `${party}: Answer direction invalid for the offer's at 1 stream position(s) — m=[0] answer 'sendrecv' invalid ` +
    `for offer 'sendonly' (callId ${callId}, CSeq 1) — RFC 3264 §6.1 / RFC3264-MUST-023`
  const charge = finding({ rule: "direction-pair-valid", detail: invalid("203.0.113.1:5080", "b-1@203.0.113.1") })
  const committed = peer({ rule: "direction-pair-valid", detail: invalid("203.0.113.1:5060", "A-9@pivot.invalid") })

  it("reads the relayed answer back to the peer: only its o= line differs", () => {
    const got = ruling([charge, committed], [message("out", "A-9@pivot.invalid", 1, ANSWER), message("in", "b-1@203.0.113.1", 1, REORIGINATED)])
    expect(got.inherited).toEqual([charge])
    expect(got.charged).toEqual([])
  })

  it("reads the relayed answer back to the peer where ours also reordered the a= lines of its m= section", () => {
    const reordered = REORIGINATED.replace("a=sendrecv\r\na=ptime:20\r\n", "a=ptime:20\r\na=sendrecv\r\n")
    expect(reordered, "the fixture reorders").not.toBe(REORIGINATED)
    const got = ruling([charge, committed], [message("out", "A-9@pivot.invalid", 1, ANSWER), message("in", "b-1@203.0.113.1", 1, reordered)])
    expect(got.inherited).toEqual([charge])
    expect(got.charged).toEqual([])
  })

  it("leaves the charge standing where ours also changed an a= direction line", () => {
    const redirected = REORIGINATED.replace("a=sendrecv", "a=sendonly")
    const got = ruling([charge, committed], [message("out", "A-9@pivot.invalid", 1, ANSWER), message("in", "b-1@203.0.113.1", 1, redirected)])
    expect(got.charged).toEqual([charge])
  })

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

  it("reads a 421 without Require back to the peer whose 421 came first", () => {
    const got = ruling([missing421(), peer421()], peerFirst("421 Extension Required"))
    expect(RfcInherit.rulesOf(got.inherited)).toEqual(["unsupported-extension-421"])
    expect(got.charged).toEqual([])
  })

  it("reads a 415 without Accept back to the peer whose 415 came first, across CSeq numbers", () => {
    const acrossCSeqs = [
      response("out", 1_423_000, "415 Unsupported Media Type", "A-9@pivot.invalid", "6 INVITE", "z9hG4bKb78b"),
      response("in", 1_427_000, "415 Unsupported Media Type", "b-1@203.0.113.1", "2 INVITE", "z9hG4bK-B-3")
    ]
    const got = ruling([missing415(), peer415()], acrossCSeqs)
    expect(RfcInherit.rulesOf(got.inherited)).toEqual(["unsupported-415-accepts"])
    expect(got.charged).toEqual([])
  })

  it("reads the same tick as the relay it is: a peer response no later than the SUT's", () => {
    const sameTick = [
      response("out", 1_423_000, "421 Extension Required", "A-9@pivot.invalid", "6 INVITE", "z9hG4bKf91b"),
      response("in", 1_423_000, "421 Extension Required", "b-1@203.0.113.1", "1 INVITE", "z9hG4bK-B-1")
    ]
    expect(ruling([missing421(), peer421()], sameTick).charged).toEqual([])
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

  it("reads the charged response alone: a relayed 100 Trying pair before a SUT-first 421 proves nothing", () => {
    const trying = [
      response("out", 1_000_000, "100 Trying", "A-9@pivot.invalid", "6 INVITE", "z9hG4bKf91b"),
      response("in", 1_001_000, "100 Trying", "b-1@203.0.113.1", "1 INVITE", "z9hG4bK-B-1"),
      response("in", 1_423_000, "421 Extension Required", "b-1@203.0.113.1", "1 INVITE", "z9hG4bK-B-1"),
      response("out", 1_427_000, "421 Extension Required", "A-9@pivot.invalid", "6 INVITE", "z9hG4bKf91b")
    ]
    const second = { leg: "B", seq: 2 }
    const charge = missing421({ offending_message: second })
    expect(ruling([charge, peer421({ offending_message: { leg: "A", seq: 2 } })], trying).charged).toEqual([charge])
  })

  it("orders first emissions only: a charge naming the SUT's retransmission after the peer's is no relay", () => {
    const original = response("in", 1_423_000, "421 Extension Required", "b-1@203.0.113.1", "1 INVITE", "z9hG4bK-B-1")
    const retransmitted = [
      original,
      response("out", 1_427_000, "421 Extension Required", "A-9@pivot.invalid", "6 INVITE", "z9hG4bKf91b"),
      { ...original, at_us: 1_923_000, repeat_of: 1 }
    ]
    const onRepeat = missing421({ offending_message: { leg: "B", seq: 2 } })
    expect(ruling([onRepeat, peer421()], retransmitted).charged).toEqual([onRepeat])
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

  it("reads the SUT's response the charge names: a composed 415 to a re-INVITE is not the relayed initial one", () => {
    const twoTransactions = [
      response("in", 1_000_000, "415 Unsupported Media Type", "b-1@203.0.113.1", "2 INVITE", "z9hG4bK-B-3"),
      response("out", 1_423_000, "415 Unsupported Media Type", "A-9@pivot.invalid", "6 INVITE", "z9hG4bKb78b"),
      response("in", 1_427_000, "415 Unsupported Media Type", "b-1@203.0.113.1", "1 INVITE", "z9hG4bK-B-1")
    ]
    expect(ruling([missing415(), peer415()], twoTransactions).charged).toHaveLength(1)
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

  it("leaves a 421 standing where the earlier peer 421 is not the one the audit charged", () => {
    const elsewhere = [
      response("out", 1_423_000, "421 Extension Required", "A-7@pivot.invalid", "6 INVITE", "z9hG4bKf91b"),
      response("in", 1_427_000, "421 Extension Required", "b-1@203.0.113.1", "1 INVITE", "z9hG4bK-B-1"),
      response("out", 1_500_000, "421 Extension Required", "A-9@pivot.invalid", "6 INVITE", "z9hG4bKf91c")
    ]
    const charge = missing421()
    expect(ruling([charge, peer421({ offending_message: { leg: "A", seq: 2 } })], elsewhere).charged).toEqual([charge])
  })

  it("leaves a 421 standing where no peer finding states the same absence", () => {
    expect(ruling([missing421()], peerFirst("421 Extension Required")).charged).toHaveLength(1)
  })

  it("never reads a response the SUT put a body of its own on through this arm", () => {
    const [peerSent, sutSent] = peerFirst("421 Extension Required")
    const composed = [
      peerSent,
      {
        ...sutSent,
        raw: Wire.textOf(sutSent).replace("Content-Length: 0\r\n\r\n", `Content-Length: ${COMPOSED.length}\r\n\r\n${COMPOSED}`)
      }
    ]
    expect(ruling([missing421(), peer421()], composed).charged).toHaveLength(1)
  })
})

describe("a body charge whose rule prints the transaction's branch", () => {
  /** A non-2xx final the audit pins by branch, as `unacked-invite-non-2xx-final` words it. */
  const unacked = (callId: string, branch: string, over: Partial<Bundle.RfcFinding> = {}): Bundle.RfcFinding =>
    finding({
      rule: "unacked-invite-non-2xx-final",
      detail:
        `${partyOf(callId)}: Sent a non-2xx final 488 to an INVITE (callId ${callId}, branch ${branch}) that was never ` +
        `ACKed — the INVITE transaction never completes; RFC 3261 §17.1.1.3`,
      ...over
    })
  const charge = unacked("b-1@203.0.113.1", "z9hG4bK-B-3")
  const its = unacked("A-9@pivot.invalid", "z9hG4bKf91b", {
    lane: "203.0.113.1:5060",
    gating: false,
    charged: "203.0.113.1:5060",
    actor: "ep0",
    offending_message: PEER_FIRST
  })
  const bodied = (dir: Bundle.Dir, callId: string, branch: string, body: string): Bundle.RecordedMessage => ({
    seq: 1,
    dir,
    at_us: 0,
    raw:
      `SIP/2.0 488 Not Acceptable Here\r\nVia: SIP/2.0/UDP 203.0.113.1:5060;branch=${branch}\r\n` +
      `Call-ID: ${callId}\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\n` +
      `Content-Length: ${body.length}\r\n\r\n${body}`
  })

  it("inherits where the pinned transaction's datagram carries the peer's body", () => {
    const relayedOnBranch = [
      bodied("out", "A-9@pivot.invalid", "z9hG4bKf91b", OFFENDING),
      bodied("in", "b-1@203.0.113.1", "z9hG4bK-B-3", OFFENDING)
    ]
    const got = ruling([charge, its], relayedOnBranch)
    expect(RfcInherit.rulesOf(got.inherited)).toEqual(["unacked-invite-non-2xx-final"])
    expect(got.charged).toEqual([])
  })

  it("stays charged where only another transaction on the same call carries it", () => {
    const otherBranch = [
      bodied("out", "A-9@pivot.invalid", "z9hG4bKf91b", OFFENDING),
      bodied("in", "b-1@203.0.113.1", "z9hG4bK-B-1", OFFENDING),
      bodied("in", "b-1@203.0.113.1", "z9hG4bK-B-3", COMPOSED)
    ]
    const onSecond = { ...charge, offending_message: { leg: "B", seq: 2 } }
    expect(ruling([onSecond, its], otherBranch).charged).toEqual([onSecond])
  })
})

describe("the offending content a detail states", () => {
  it("erases the call identity the two legs necessarily differ in", () => {
    expect(RfcInherit.contentOf("m=[0] (callId b-1@203.0.113.1, CSeq 2) — RFC 3264")).toBe(
      "m=[0] (callId ~, CSeq ~) — RFC 3264"
    )
  })

  it("erases the Via branch with the rest of the transaction identity", () => {
    expect(
      RfcInherit.contentOf("x sent 421 response (callId b-1@203.0.113.1, branch z9hG4bK-A-18d4f0e30e46e91d0-1) lacks Require")
    ).toBe("x sent 421 response (callId ~, branch ~) lacks Require")
  })

  it("erases the party the detail opens on: the same deviation sent by two parties", () => {
    const sut = RfcInherit.contentOf("203.0.113.1:5080: Sent 421 response (callId b-1@h) lacks Require", "203.0.113.1:5080")
    const its = RfcInherit.contentOf("203.0.113.2:0#ep0: Sent 421 response (callId A-9@h) lacks Require", "203.0.113.2:0#ep0")
    expect(sut).toBe("~: Sent 421 response (callId ~) lacks Require")
    expect(its).toBe(sut)
    expect(RfcInherit.contentOf("203.0.113.1:5080: Sent 421", "203.0.113.9:5080")).toBe("203.0.113.1:5080: Sent 421")
  })

  it("erases the party wherever the detail names it, not only where it opens", () => {
    const trying = (party: string) =>
      `${party}: received 2 100 Trying for INVITE CSeq=1 Call-ID=x against 1 INVITE(s) sent — ${party} sent a 100 beyond one per INVITE`
    expect(RfcInherit.contentOf(trying("203.0.113.1:5080"), "203.0.113.1:5080")).toBe(
      "~: received 2 100 Trying for INVITE CSeq=1 Call-ID=x against 1 INVITE(s) sent — ~ sent a 100 beyond one per INVITE"
    )
    expect(RfcInherit.contentOf(trying("203.0.113.1:5080"), "203.0.113.1:5080"))
      .toBe(RfcInherit.contentOf(trying("203.0.113.2:0#ep0"), "203.0.113.2:0#ep0"))
    expect(RfcInherit.contentOf("203.0.113.1:50800: x", "203.0.113.1:5080"), "a longer address is another party").toBe("203.0.113.1:50800: x")
  })

  it("keeps a branch that lacks the cookie: that value is what branch-prefix charges", () => {
    const detail =
      `INVITE top Via branch "abc123" does not begin with the RFC 3261 magic cookie "z9hG4bK" ` +
      `(§8.1.1.7) — a downstream element cannot treat it as an RFC-3261 transaction id`
    expect(RfcInherit.contentOf(detail)).toBe(detail)
  })

  it("keeps every value the rule printed, so two different deviations never compare equal", () => {
    const one = "Sent second reliable 1xx (status 180, RSeq=625709, callId A-9@x) before prior RSeq 625708 PRACKed"
    const two = "Sent second reliable 1xx (status 180, RSeq=5404210, callId b-1@y) before prior RSeq 5404209 PRACKed"
    expect(RfcInherit.contentOf(one)).not.toBe(RfcInherit.contentOf(two))
  })
})

/**
 * The two readings that clear a SUT charge, put to the three relayed violations
 * the document's `relays` statement was made for: an ACK body on a completed
 * round, a 2xx answering no offer, a payload type remapped. The details are the
 * live audit's own wording.
 */
describe("the run's reading beside the document's relays statement", () => {
  const SDP = `v=0\r\no=- 7 7 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 18\r\n`
  const REBOOKED = SDP.replace("c=IN IP4 192.0.2.1", "c=IN IP4 198.51.100.7")
  const ackBody = (callId: string, cseq: number) =>
    `${partyOf(callId)}: Sent an ACK (callId ${callId}, CSeq ${cseq}) carrying a session description (audio/RTP/AVP) although the ` +
    `offer/answer exchange it acknowledges was already complete — expected no body on this ACK ` +
    `(Content-Length: 0), RFC 3261 §13.2.2.4 / §13.2.1`
  const charge = finding({ rule: "ack-body-after-complete-offer-answer", detail: ackBody("b-1@203.0.113.1", 1) })
  const committed = peer({ rule: "ack-body-after-complete-offer-answer", detail: ackBody("A-9@pivot.invalid", 6), cancelled_by: "stated" })
  const ack = (dir: Bundle.Dir, callId: string, cseq: number, body: string): Bundle.RecordedMessage => ({
    seq: 1,
    dir,
    at_us: 0,
    raw: `ACK sip:b@192.0.2.2 SIP/2.0\r\nCall-ID: ${callId}\r\nCSeq: ${cseq} ACK\r\nContent-Type: application/sdp\r\nContent-Length: ${body.length}\r\n\r\n${body}`
  })

  it("clears a peer's body ours carried byte for byte, the document stating nothing", () => {
    const got = ruling([charge, committed], [ack("out", "A-9@pivot.invalid", 6, SDP), ack("in", "b-1@203.0.113.1", 1, SDP)])
    expect(got.charged).toEqual([])
    expect(RfcInherit.rulesOf(got.inherited)).toEqual(["ack-body-after-complete-offer-answer"])
  })

  it("leaves standing a peer's body ours rebooked (a c= of its own): only the relays statement clears it", () => {
    const got = ruling([charge, committed], [ack("out", "A-9@pivot.invalid", 6, SDP), ack("in", "b-1@203.0.113.1", 1, REBOOKED)])
    expect(got.charged).toEqual([charge])
  })

  it("clears a bodiless 2xx ours relayed after the peer's, the document stating nothing", () => {
    const unanswered = (callId: string, cseq: number) =>
      `${partyOf(callId)}: Sent a 200 (callId ${callId}, CSeq ${cseq}) carrying no session description although the request it ` +
      `answers offered one (audio/RTP/AVP) and no reliable message had answered it — expected the answer in this ` +
      `final, RFC 3261 §13.2.1 / RFC 3264 §6`
    const sut = finding({ rule: "final-2xx-answers-the-offer", detail: unanswered("b-1@203.0.113.1", 1) })
    const its = peer({ rule: "final-2xx-answers-the-offer", detail: unanswered("A-9@pivot.invalid", 6), cancelled_by: "stated" })
    const run = [
      response("out", 10, "200 OK", "A-9@pivot.invalid", "6 INVITE", "z9hG4bK-a"),
      response("in", 12, "200 OK", "b-1@203.0.113.1", "1 INVITE", "z9hG4bK-b")
    ]
    expect(ruling([sut, its], run).charged).toEqual([])
  })

  it("never re-rules a charge the relays statement cancelled in the run: it arrives non-gating, attributed", () => {
    const cancelled = { ...charge, gating: false, cancelled_by: "relayed: … the reference relays it too", caused_by: "uac1" }
    const got = ruling([cancelled, committed], [ack("out", "A-9@pivot.invalid", 6, SDP), ack("in", "b-1@203.0.113.1", 1, REBOOKED)])
    expect(got).toEqual({ inherited: [], charged: [], relayed: [cancelled], source: [] })
  })
})
