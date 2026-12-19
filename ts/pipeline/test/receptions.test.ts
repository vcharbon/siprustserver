import { Bundle } from "@sip/contracts"
import { describe, expect, it } from "vitest"
import { byeAheadOfInviteFinal, receptionsOf, sentOf } from "../src/receptions.js"

const line = (raw: string, over: Record<string, unknown> = {}): Bundle.RecordedMessage =>
  Bundle.decodeRecordedMessageSync({ at_us: 0, dir: "in", seq: 1, raw, ...over })

const crlf = (lines: ReadonlyArray<string>): string => [...lines, ""].join("\r\n")

const notify = (state: string, frag: string, step?: string, repeat = false) => {
  const body = `${frag}\r\n`
  return line(
    crlf([
      "NOTIFY sip:t@192.0.2.2 SIP/2.0",
      "CSeq: 3 NOTIFY",
      "Event: refer",
      `Subscription-State: ${state}`,
      "Content-Type: message/sipfrag",
      `Content-Length: ${body.length}`,
      ""
    ]) + body,
    {
      body: { content_type: "message/sipfrag", len: body.length },
      ...(step === undefined ? {} : { step }),
      ...(repeat ? { repeat_of: 1 } : {})
    }
  )
}

describe("receptionsOf", () => {
  it("states each received datagram's step, start line, CSeq number and method, subscription state, sipfrag status and origin", () => {
    const sdp = "v=0\r\no=- 7 8 IN IP4 192.0.2.1\r\ns=-\r\n"
    const ack = line(
      crlf(["ACK sip:t@192.0.2.2 SIP/2.0", "CSeq: 1 ACK", "Content-Type: application/sdp", `Content-Length: ${sdp.length}`, ""]) + sdp,
      { body: { content_type: "application/sdp", len: sdp.length }, step: "s9" }
    )
    const answer = line(crlf(["SIP/2.0 200 OK", "CSeq: 1 CANCEL", "Content-Length: 0", ""]))
    const sent = line(crlf(["BYE sip:t@192.0.2.2 SIP/2.0", "CSeq: 4 BYE", "Content-Length: 0", ""]), { dir: "out" })
    const got = receptionsOf(
      new Map([
        ["A", [ack, answer, sent, notify("pending;expires=60", "SIP/2.0 100 Trying", "s11"), notify("terminated;reason=noresource", "SIP/2.0 403 Forbidden")]],
        ["B", [sent]]
      ])
    )
    expect(got.get("A")).toEqual([
      { atUs: 0, step: "s9", method: "ACK", cseqMethod: "ACK", cseq: 1, origin: "o=- 7 8 IN IP4 192.0.2.1" },
      { atUs: 0, status: 200, cseqMethod: "CANCEL", cseq: 1 },
      { atUs: 0, step: "s11", method: "NOTIFY", cseqMethod: "NOTIFY", cseq: 3, subscriptionState: "pending", fragStatus: 100 },
      { atUs: 0, method: "NOTIFY", cseqMethod: "NOTIFY", cseq: 3, subscriptionState: "terminated", fragStatus: 403 }
    ])
    // A leg that only sent has no entry.
    expect(got.has("B")).toBe(false)
  })

  it("states a reliable provisional's RSeq and a PRACK's RAck (RFC 3262 §7.1, §7.2)", () => {
    const reliable = line(crlf(["SIP/2.0 180 Ringing", "CSeq: 1 INVITE", "Require: 100rel", "RSeq: 7", "Content-Length: 0", ""]))
    const prack = line(crlf(["PRACK sip:t@192.0.2.2 SIP/2.0", "CSeq: 2 PRACK", "RAck: 7 1 INVITE", "Content-Length: 0", ""]))
    const unreadable = line(crlf(["PRACK sip:t@192.0.2.2 SIP/2.0", "CSeq: 3 PRACK", "RAck: 7 INVITE", "Content-Length: 0", ""]))
    expect(receptionsOf(new Map([["A", [reliable, prack, unreadable]]])).get("A")).toEqual([
      { atUs: 0, status: 180, cseqMethod: "INVITE", cseq: 1, rseq: 7 },
      { atUs: 0, method: "PRACK", cseqMethod: "PRACK", cseq: 2, rack: { rseq: 7, cseq: 1, method: "INVITE" } },
      { atUs: 0, method: "PRACK", cseqMethod: "PRACK", cseq: 3 }
    ])
  })

  it("states an RSeq only on a provisional whose Require lists 100rel (RFC 3262 §3)", () => {
    const required = line(crlf(["SIP/2.0 183 Session Progress", "CSeq: 1 INVITE", "Require: precondition, 100rel", "RSeq: 7", "Content-Length: 0", ""]))
    const supported = line(crlf(["SIP/2.0 180 Ringing", "CSeq: 1 INVITE", "Supported: 100rel", "RSeq: 8", "Content-Length: 0", ""]))
    expect(receptionsOf(new Map([["A", [required, supported]]])).get("A")?.map((r) => r.rseq)).toEqual([7, undefined])
  })

  it("reads an RSeq and a RAck's numbers up to 2**32 - 1, and a RAck's method as a token (RFC 3262 §7.1, §7.2)", () => {
    const provisional = (rseq: string) =>
      line(crlf(["SIP/2.0 180 Ringing", "CSeq: 1 INVITE", "Require: 100rel", `RSeq: ${rseq}`, "Content-Length: 0", ""]))
    const prack = (rack: string) => line(crlf(["PRACK sip:t@192.0.2.2 SIP/2.0", "CSeq: 2 PRACK", `RAck: ${rack}`, "Content-Length: 0", ""]))
    const got = receptionsOf(new Map([["A", [
      provisional("4294967295"),
      provisional("4294967296"),
      prack("4294967295 4294967295 INVITE"),
      prack("4294967296 1 INVITE"),
      prack("1 4294967296 INVITE"),
      prack("1 1 INV/ITE")
    ]]])).get("A")
    expect(got?.map((r) => r.rseq ?? r.rack ?? "none")).toEqual([
      4294967295,
      "none",
      { rseq: 4294967295, cseq: 4294967295, method: "INVITE" },
      "none",
      "none",
      "none"
    ])
  })

  it("leaves retransmissions out", () => {
    const got = receptionsOf(new Map([["A", [notify("active", "SIP/2.0 100 Trying", "s11"), notify("active", "SIP/2.0 100 Trying", undefined, true)]]]))
    expect(got.get("A")).toHaveLength(1)
  })
})

describe("sentOf", () => {
  it("states each datagram the leg's actor sent, its From and its instant included, retransmissions left out", () => {
    const update = line(crlf(["UPDATE sip:t@192.0.2.2 SIP/2.0", "From: <sip:+339@h.example>;tag=x", "CSeq: 5 UPDATE", "Content-Length: 0", ""]), {
      dir: "out",
      step: "s20",
      at_us: 7_000
    })
    const again = line(crlf(["UPDATE sip:t@192.0.2.2 SIP/2.0", "From: <sip:+339@h.example>;tag=x", "CSeq: 5 UPDATE", "Content-Length: 0", ""]), { dir: "out", repeat_of: 1 })
    const received = line(crlf(["SIP/2.0 200 OK", "From: <sip:+339@h.example>;tag=x", "CSeq: 5 UPDATE", "Content-Length: 0", ""]))
    const got = sentOf(new Map([["A", [update, again, received]], ["B", [received]]]))
    expect(got.get("A")).toEqual([{ atUs: 7_000, step: "s20", method: "UPDATE", cseqMethod: "UPDATE", cseq: 5, from: "<sip:+339@h.example>;tag=x" }])
    expect(got.has("B")).toBe(false)
  })
})

describe("byeAheadOfInviteFinal", () => {
  const out = (lines: ReadonlyArray<string>) => line(crlf([...lines, "Content-Length: 0", ""]), { dir: "out" })
  const into = (lines: ReadonlyArray<string>) => line(crlf([...lines, "Content-Length: 0", ""]))
  const invite = out(["INVITE sip:t@192.0.2.2 SIP/2.0", "CSeq: 1 INVITE"])
  const bye = out(["BYE sip:t@192.0.2.2 SIP/2.0", "CSeq: 2 BYE"])
  const ringing = into(["SIP/2.0 180 Ringing", "CSeq: 1 INVITE"])
  const terminated = into(["SIP/2.0 487 Request Terminated", "CSeq: 1 INVITE"])

  it("names the leg whose BYE left before any final to its INVITE arrived, a provisional being no final", () => {
    const got = byeAheadOfInviteFinal(new Map([["A", [invite, ringing, bye, terminated]], ["C", [invite, bye]]]))
    expect([...got].sort()).toEqual(["A", "C"])
  })

  it("leaves out the leg whose final came first, and a leg that sent no INVITE", () => {
    const got = byeAheadOfInviteFinal(new Map([["B", [invite, terminated, bye]], ["D", [into(["INVITE sip:a@192.0.2.1 SIP/2.0", "CSeq: 1 INVITE"]), bye]]]))
    expect(got.size).toBe(0)
  })
})

describe("a summary's Record-Route", () => {
  it("states every Record-Route value the datagram carries, in order, and none where it carries none", () => {
    const answer = line(
      crlf(["SIP/2.0 200 OK", "Record-Route: <sip:192.0.2.7;lr>, <sip:192.0.2.8;lr>", "Record-Route: <sip:192.0.2.9;lr>", "CSeq: 1 INVITE", "Content-Length: 0", ""]),
      { dir: "out" }
    )
    const plain = line(crlf(["SIP/2.0 200 OK", "CSeq: 2 BYE", "Content-Length: 0", ""]), { dir: "out" })
    expect(sentOf(new Map([["B", [answer, plain]]])).get("B")).toEqual([
      { atUs: 0, status: 200, cseqMethod: "INVITE", cseq: 1, recordRoute: ["<sip:192.0.2.7;lr>", "<sip:192.0.2.8;lr>", "<sip:192.0.2.9;lr>"] },
      { atUs: 0, status: 200, cseqMethod: "BYE", cseq: 2 }
    ])
  })
})

describe("a summary's wire time, To-tag, Contact and Reason", () => {
  it("states when it left, the To's tag outside the address, the first Contact as written, and every Reason item in order", () => {
    const cancel = line(
      crlf([
        "CANCEL sip:bob@192.0.2.2 SIP/2.0",
        'To: "Bob ;tag=no" <sip:bob@192.0.2.2;tag=uri>',
        "CSeq: 1 CANCEL",
        'Reason: Q.850;cause=31;text="a; b", SIP;cause=487',
        "Reason: SIP;cause=200",
        "Content-Length: 0",
        ""
      ]),
      { dir: "out", at_us: 1_500_000 }
    )
    const ringing = line(
      crlf([
        "SIP/2.0 180 Ringing",
        "To: <sip:bob@192.0.2.2> ; tag = 8f2a",
        "Contact: <sip:192.0.2.2:5090>",
        "Contact: <sip:192.0.2.3:5090>",
        "CSeq: 1 INVITE",
        "Content-Length: 0",
        ""
      ]),
      { at_us: 2_000_000 }
    )
    expect(sentOf(new Map([["A", [cancel]]])).get("A")).toEqual([
      { atUs: 1_500_000, method: "CANCEL", cseqMethod: "CANCEL", cseq: 1, reason: ['Q.850;cause=31;text="a; b"', "SIP;cause=487", "SIP;cause=200"] }
    ])
    expect(receptionsOf(new Map([["A", [ringing]]])).get("A")).toEqual([
      { atUs: 2_000_000, status: 180, cseqMethod: "INVITE", cseq: 1, toTag: "8f2a", contact: "<sip:192.0.2.2:5090>" }
    ])
  })
})
