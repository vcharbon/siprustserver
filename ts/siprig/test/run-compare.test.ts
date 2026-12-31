/**
 * What `compare` says of two results: every difference on the wire but what
 * is made for each call, and the reasons that one side alone has.
 */
import { inspect } from "node:util"
import { describe, expect, it } from "vitest"
import { compare } from "../src/run-compare.ts"
import { Evidenced } from "../src/run-messages.ts"
import { CaseRun } from "../src/run-results.ts"
import type { CaseResult, Failure } from "../src/run-surface.ts"

const lines = (...text: ReadonlyArray<string>): string => text.join("\r\n")

/** What one call is made with. */
interface Made {
  readonly n: number
  readonly host: string
  readonly port: number
}

const ONE: Made = { n: 1, host: "192.0.2.10", port: 5060 }
const OTHER: Made = { n: 27, host: "198.51.100.7", port: 41822 }

const offer = ({ host, n, port }: Made, ...more: ReadonlyArray<string>): string =>
  lines("v=0", `o=alice ${n}00 ${n} IN IP4 ${host}`, "s=-", `c=IN IP4 ${host}`, "t=0 0", `m=audio ${port} RTP/AVP 0`, "a=rtpmap:0 PCMU/8000", `a=rtcp:${port + 1}`, ...more, "")

interface Parts {
  readonly start: string
  readonly headers?: ReadonlyArray<string>
  readonly type?: string
  readonly body?: string
}

/** A message of the call `made`, its own values those a stack makes for each call; an INVITE opens its dialog. */
const message = (made: Made, method: string, { body = "", headers = [], start, type = "application/sdp" }: Parts): string => {
  const { host, n, port } = made
  return lines(
    start,
    `Via: SIP/2.0/UDP ${host}:${port};branch=z9hG4bK${n}a;rport=${port};received=${host}`,
    `From: <sip:alice@atlanta.example.com>;tag=${n}f`,
    `To: <sip:bob@biloxi.example.com>${start.startsWith("INVITE ") ? "" : `;tag=${n}t`}`,
    `Call-ID: ${n}-call@${host}`,
    `CSeq: ${n} ${method}`,
    `Date: Sat, 13 Nov 2010 23:29:${String(n).padStart(2, "0")} GMT`,
    ...headers,
    ...(body === "" ? [] : [`Content-Type: ${type}`]),
    `Content-Length: ${body.length}`,
    "",
    body
  )
}

/** A result of the lane `lane` whose leg A holds `messages`, or that failed for `failures`. */
const result = (messages: ReadonlyArray<string>, failures: ReadonlyArray<Failure> = [], config: unknown = null, lane = "lab"): CaseResult => {
  const recording = { A: messages.map((raw, at) => JSON.stringify({ dir: "out", at_us: at * 1000, seq: at + 1, leg: "A", raw })).join("\n") }
  return new CaseRun("call", failures.length === 0 ? "pass" : "failure", failures, [], "/runs/1/bundles/call", new Evidenced({ recording, pivot: null, media: null, audio: [], config }, "call"), lane)
}

const INVITE = "INVITE sip:bob@biloxi.example.com SIP/2.0"

/** An INVITE of the call `made`. */
const invite = (made: Made, parts: Partial<Parts> = {}): string => message(made, "INVITE", { start: INVITE, body: offer(made), ...parts })

/** What `compare` prints of an INVITE that is `a` on one side and `b` on the other. */
const told = (a: Partial<Parts>, b: Partial<Parts>): string => {
  const compared = compare(result([invite(ONE, a)]), result([invite(ONE, b)]))
  expect(compared.same).toBe(false)
  return inspect(compared)
}

describe("two calls compared", () => {
  it("differ in the user of the Request-URI", () => {
    const said = told({}, { start: "INVITE sip:carol@biloxi.example.com SIP/2.0" })
    expect(said).toContain("sip:bob@")
    expect(said).toContain("sip:carol@")
  })

  it("differ in any line of the session description, an address of no party among them", () => {
    expect(told({}, { body: offer(ONE, "b=AS:64") })).toContain("b=AS:64")
    expect(told({}, { body: offer(ONE).replace("c=IN IP4 192.0.2.10", "c=IN IP4 0.0.0.0") })).toContain("0.0.0.0")
    expect(told({}, { body: offer(ONE).replace("m=audio 5060", "m=audio 0") })).toContain("m=audio 0 RTP/AVP 0")
  })

  it("differ in the body of another type", () => {
    const pressed = (digit: number) => ({ start: "INFO sip:bob@biloxi.example.com SIP/2.0", type: "application/dtmf-relay", body: `Signal=${digit}\r\nDuration=160\r\n` })
    const said = told(pressed(5), pressed(9))
    expect(said).toContain("Signal=5")
    expect(said).toContain("Signal=9")
  })

  it("differ in the Contact a redirection names", () => {
    const moved = (user: string) => ({ start: "SIP/2.0 302 Moved Temporarily", headers: [`Contact: <sip:${user}@192.0.2.30>`], body: "" })
    expect(told(moved("carol"), moved("dave"))).toContain("sip:dave@")
  })

  it("differ where they failed for other reasons", () => {
    const failed = (expected: string) => result([invite(ONE)], [{ check: "A final status", expected, seen: "486" }])
    const compared = compare(failed("404"), failed("480"))
    expect(compared.same).toBe(false)
    expect(inspect(compared)).toContain("expected 480, seen 486")
    expect(compare(failed("404"), failed("404")).same).toBe(true)
  })

  it("are the same but for what the rig wrote to reach a lane, and nothing more", () => {
    const pin = JSON.stringify({ to: { host: "192.0.2.30", port: 5070 } })
    const config = { call_headers: { c1: { "X-Pin": pin } } }
    const pinned = (value: string, uri = "sip:192.0.2.30:5070") =>
      result([invite(ONE, { headers: [`X-Pin: ${value}`] }), invite(ONE, { start: `INVITE ${uri} SIP/2.0` })], [], config, "other")
    const plain = result([invite(ONE), invite(ONE)])
    expect(inspect(compare(plain, pinned(pin)))).toBe("same call: a pass, b pass")
    expect(inspect(compare(plain, pinned("another")))).toContain("x-pin none | \"another\"")
    for (const uri of ["sip:carol@192.0.2.30:5070", "sip:192.0.2.30:5071", "sip:192.0.2.3:5070"]) {
      expect(inspect(compare(plain, pinned(pin, uri))), uri).toContain("request-uri")
    }
  })

  it("are the same but for what is made for each call", () => {
    const keyed = ({ n, port, host }: Made) => [
      `a=ice-ufrag:u${n}`,
      `a=ice-pwd:p${n}`,
      `a=candidate:${n} 1 udp ${n}30706431 ${host} ${port} typ host`,
      `a=fingerprint:sha-256 AA:${n}`,
      `a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:key${n}`
    ]
    const call = (made: Made) => {
      const { host, n, port } = made
      const target = `sip:b2bua@${host}:${port};ref=${n}-call%40${host};leg=${n}`
      return result([
        invite(made, { body: offer(made, ...keyed(made)), headers: [`Contact: <${target};transport=udp>`, `Record-Route: <sip:${host}:${port};lr;id=${n}>`] }),
        message(made, "PRACK", { start: `PRACK ${target} SIP/2.0`, headers: [`RAck: ${n}7 ${n} INVITE`] }),
        message(made, "REFER", {
          start: `REFER ${target} SIP/2.0`,
          headers: [`Refer-To: <sip:carol@${host}?Replaces=${n}-call%40${host}%3Bto-tag%3D${n}t%3Bfrom-tag%3D${n}f>`]
        })
      ], [{ check: "calls-ended", seen: `the system still serves ${n}-call@${host} at ${host}:${port}` }])
    }
    expect(inspect(compare(call(ONE), call(OTHER)))).toBe("same call: a failure, b failure")
  })
})
