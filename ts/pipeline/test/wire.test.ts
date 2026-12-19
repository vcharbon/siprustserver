/**
 * The header-value readers the tier model leans on: a From/To value as a
 * dialog identity.
 */
import { describe, expect, it } from "vitest"
import { Wire } from "@sip/contracts"
import { bodyBytesOf, canonicalName, headersInOrder, identityNameAddr, sameHeader } from "../src/wire.js"

describe("a header name's compact form", () => {
  it("resolves to the name its RFC defines it for", () => {
    const forms: ReadonlyArray<readonly [string, string]> = [
      ["k", "supported"],
      ["u", "allow-events"],
      ["y", "identity"],
      ["a", "accept-contact"],
      ["j", "reject-contact"],
      ["d", "request-disposition"],
      ["U ", "allow-events"]
    ]
    for (const [compact, name] of forms) expect(canonicalName(compact), compact).toBe(name)
  })
})

describe("a From/To value as a dialog identity", () => {
  it("drops the tag and keeps every other header parameter in order", () => {
    expect(identityNameAddr("\"A\" <sip:+15556000001@h;user=phone>;x-param=1;tag=t1;x=y")).toBe(
      "\"A\" <sip:+15556000001@h;user=phone>;x-param=1;x=y"
    )
  })

  it("reads a `<` and a `;tag=` inside a quoted display name as the name's own", () => {
    expect(identityNameAddr("\"a<b;tag=x\" <sip:u@h>;tag=t1;p=1")).toBe("\"a<b;tag=x\" <sip:u@h>;p=1")
  })

  it("keeps a quoted header parameter value whole, its `;` included", () => {
    expect(identityNameAddr("<sip:u@h>;tag=t1;note=\"a;tag=b\";p=1")).toBe("<sip:u@h>;note=\"a;tag=b\";p=1")
  })

  it("brackets a bare addr-spec so its parameters stay the header's own (RFC 3261 §20.10)", () => {
    expect(identityNameAddr("sip:u@h;user=phone;tag=t1")).toBe("<sip:u@h>;user=phone")
  })
})

describe("a datagram whose head is not UTF-8", () => {
  /**
   * A display name carrying a supplementary character as two UTF-8-encoded
   * surrogates (CESU-8) is not UTF-8, so the datagram rides the opaque arm.
   * Its head is still a header block and its body still follows the blank
   * line: the split is bytewise, the head read one character per byte.
   */
  const head =
    "SIP/2.0 180 Ringing\r\nFrom: \"Ann \xed\xa0\xbc\xed\xbc\xb9\" <sip:a@h>;tag=1\r\n" +
    "To: <sip:b@h>;tag=2\r\nCall-ID: c\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\n" +
    "Content-Length: 4\r\n\r\n"
  const bytes = Uint8Array.from([...head, ..."v=0\n"].map((c) => c.charCodeAt(0)))
  const msg: Wire.Msg = { raw_b64: Wire.base64Of(bytes) }

  it("is the opaque arm", () => {
    expect(Wire.payloadOfBytes(bytes)._tag).toBe("opaque")
  })

  it("still states its headers, in wire order", () => {
    expect(headersInOrder(msg).map((h) => h.name)).toEqual([
      "From",
      "To",
      "Call-ID",
      "CSeq",
      "Content-Type",
      "Content-Length"
    ])
    expect(headersInOrder(msg)[0]!.value).toBe("\"Ann \xed\xa0\xbc\xed\xbc\xb9\" <sip:a@h>;tag=1")
  })

  it("still states its body, as the bytes after the blank line", () => {
    expect([...bodyBytesOf(msg)]).toEqual([..."v=0\n"].map((c) => c.charCodeAt(0)))
  })
})

describe("a header name under its compact form", () => {
  /**
   * Every compact form IANA's SIP parameters registry lists, and the long
   * name it stands for: the table `sip-message` reads under
   * (`parser/custom/compact_forms.rs`).
   */
  const registered: ReadonlyArray<readonly [string, string]> = [
    ["a", "Accept-Contact"],
    ["b", "Referred-By"],
    ["c", "Content-Type"],
    ["d", "Request-Disposition"],
    ["e", "Content-Encoding"],
    ["f", "From"],
    ["i", "Call-ID"],
    ["j", "Reject-Contact"],
    ["k", "Supported"],
    ["l", "Content-Length"],
    ["m", "Contact"],
    ["o", "Event"],
    ["r", "Refer-To"],
    ["s", "Subject"],
    ["t", "To"],
    ["u", "Allow-Events"],
    ["v", "Via"],
    ["x", "Session-Expires"],
    ["y", "Identity"]
  ]

  it.each(registered)("names under %s the header %s, in either case", (compact, long) => {
    expect(canonicalName(compact)).toBe(long.toLowerCase())
    expect(sameHeader(compact.toUpperCase(), long)).toBe(true)
  })

  it("names under a letter the registry does not list the header of that one-letter name", () => {
    expect(canonicalName("g")).toBe("g")
    expect(sameHeader("z", "z")).toBe(true)
  })
})
