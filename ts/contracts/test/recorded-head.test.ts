/**
 * A recorded datagram's head facts: a request's method, a response's status,
 * the CSeq method, the Call-ID and the top Via's sent-by, in each arm a line carries its datagram in,
 * a compact header name read as its full name.
 */
import { describe, expect, it } from "vitest"
import { decodeRecordedMessageSync, recordedHeadOf } from "../src/bundle/index.js"

const line = (fields: Record<string, unknown>) => decodeRecordedMessageSync({ seq: 1, dir: "out", at_us: 0, ...fields })

describe("the head facts of a recorded datagram", () => {
  it("reads a request's method, CSeq method and a compact Call-ID", () => {
    const raw = "invite sip:b@example.invalid SIP/2.0\r\ni: c1@example.invalid\r\nCSeq: 1 invite\r\n\r\n"
    expect(recordedHeadOf(line({ raw }))).toEqual({
      method: "INVITE",
      status: undefined,
      cseqMethod: "INVITE",
      callId: "c1@example.invalid"
    })
  })

  it("reads a response's status from the head arm, its body never read as a header", () => {
    const head = "SIP/2.0 200 OK\r\nCall-ID: c1@example.invalid\r\nCSeq: 1 INVITE\r\nContent-Length: 4\r\n\r\n"
    const message = line({ head, body_b64: btoa("ÿþA:") })
    expect(recordedHeadOf(message)).toEqual({ method: undefined, status: 200, cseqMethod: "INVITE", callId: "c1@example.invalid" })
  })

  it("reads the top Via's sent-by, compact or not, an IPv6 host in brackets, a hostname as written", () => {
    const via = (header: string) =>
      recordedHeadOf(line({ raw: `BYE sip:b@example.invalid SIP/2.0\r\n${header}\r\nVia: SIP/2.0/UDP 192.0.2.9:5070\r\n\r\n` }))
        .topViaSentBy
    expect(via("v: SIP/2.0/UDP [2001:db8::5]:5062;branch=z9hG4bK1, SIP/2.0/UDP 192.0.2.8")).toBe("[2001:db8::5]:5062")
    expect(via("Via: SIP / 2.0 / UDP 192.0.2.7;rport;branch=z9hG4bK2")).toBe("192.0.2.7")
    expect(via("VIA: SIP/2.0/TCP host.example.invalid:5080;branch=z9hG4bK3")).toBe("host.example.invalid:5080")
  })

  it("states nothing a head does not carry", () => {
    expect(recordedHeadOf(line({ raw: "garbage\r\n\r\n" }))).toEqual({
      method: undefined,
      status: undefined,
      cseqMethod: undefined,
      callId: undefined
    })
  })
})
