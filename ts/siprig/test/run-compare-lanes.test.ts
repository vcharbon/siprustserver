/**
 * What `compare` says of what the rig writes to reach a lane: on one lane a
 * system that relays it, or that drops or changes the user the case dialled,
 * differs from one that does not; across lanes only the dial's own part is
 * left out.
 */
import { inspect } from "node:util"
import { describe, expect, it } from "vitest"
import { compare } from "../src/run-compare.ts"
import { Evidenced } from "../src/run-messages.ts"
import { CaseRun } from "../src/run-results.ts"
import type { CaseResult } from "../src/run-surface.ts"

/** The address a call's dial has the system send it to, of the call's own port. */
interface Dial {
  readonly port: number
  readonly nonce: string
}

const ONE: Dial = { port: 41001, nonce: "n-1" }
const OTHER: Dial = { port: 52002, nonce: "n-2" }

const pinOf = ({ port }: Dial): string => JSON.stringify({ to: { host: "192.0.2.30", port } })

const request = (method: string, uri: string, branch: string, headers: ReadonlyArray<string>): string =>
  [
    `${method} ${uri} SIP/2.0`,
    `Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK${branch}`,
    "From: <sip:alice@atlanta.example.com>;tag=1",
    "To: <sip:bob@biloxi.example.com>",
    `Call-ID: ${branch}@192.0.2.1`,
    `CSeq: 1 ${method}`,
    ...headers,
    "Content-Length: 0",
    "",
    ""
  ].join("\r\n")

/** A call to bob on `lane`, dialled as `dial` states: the system sends the called party an INVITE then a CANCEL to `uri`, with the header lines `relayed`. */
const call = (lane: string, dial: Dial, uri: string, relayed: ReadonlyArray<string> = []): CaseResult => {
  const stamps = { "X-Pin": pinOf(dial), "X-Nonce": dial.nonce }
  const line = (leg: string, dir: string, seq: number, raw: string) => JSON.stringify({ dir, at_us: seq * 1000, seq, leg, raw })
  const recording = {
    A: line("A", "out", 1, request("INVITE", "sip:bob@biloxi.example.com", "a", Object.entries(stamps).map(([name, value]) => `${name}: ${value}`))),
    B: [
      line("B", "in", 2, request("INVITE", uri, "b", relayed)),
      line("B", "in", 3, request("CANCEL", uri, "b", []))
    ].join("\n")
  }
  const config = { injected_headers: { "X-Nonce": dial.nonce }, call_headers: { c1: { "X-Pin": pinOf(dial) } } }
  return new CaseRun("call", "pass", [], [], "/runs/1/bundles/call", new Evidenced({ recording, pivot: null, media: null, audio: [], config }, "call"), lane)
}

const pinned = ({ port }: Dial): string => `sip:192.0.2.30:${port}`

describe("two calls of one lane compared", () => {
  it("are the same where each says the same of its own dial", () => {
    expect(inspect(compare(call("lab", ONE, pinned(ONE)), call("lab", OTHER, pinned(OTHER))))).toBe("same call: a pass, b pass")
  })

  it("differ where the system of one relays what the rig wrote", () => {
    const said = inspect(compare(call("lab", ONE, pinned(ONE)), call("lab", OTHER, pinned(OTHER), [`X-Pin: ${pinOf(OTHER)}`])))
    expect(said).toContain("B INVITE: x-pin none |")
  })

  it("differ where the system of one drops the dialled user, or sends another", () => {
    const at = (user: string, { port }: Dial, more = "") => `sip:${user}@192.0.2.30:${port}${more}`
    expect(inspect(compare(call("lab", ONE, at("bob", ONE)), call("lab", OTHER, pinned(OTHER))))).toContain(`B INVITE: request-uri "sip:bob@<host>" | "sip:<host>"`)
    expect(inspect(compare(call("lab", ONE, pinned(ONE)), call("lab", OTHER, at("mallory", OTHER, ";x=1"))))).toContain(`request-uri "sip:<host>" | "sip:mallory@<host>;x=1"`)
  })
})

describe("two calls of two lanes compared", () => {
  const plain = (uri: string) => call("simulated", ONE, uri)

  it("are the same where one system dials the user, the other the address its dial states", () => {
    expect(inspect(compare(plain("sip:bob@biloxi.example.com"), call("lab", OTHER, pinned(OTHER))))).toBe("same call: a pass, b pass")
  })

  it("differ in a user the case did not dial, and in what the dial did not write", () => {
    const said = (uri: string) => inspect(compare(plain(uri), call("lab", OTHER, pinned(OTHER))))
    expect(said("sip:mallory@biloxi.example.com")).toContain(`B INVITE: request-uri "sip:mallory@<host>" | "sip:bob@<host>"`)
    expect(said("sip:bob@biloxi.example.com;x=1")).toContain("B CANCEL: request-uri")
  })

  it("differ where the system of one relays what the rig wrote", () => {
    const said = inspect(compare(plain("sip:bob@biloxi.example.com"), call("lab", OTHER, pinned(OTHER), [`X-Nonce: ${OTHER.nonce}`])))
    expect(said).toContain("B INVITE: x-nonce none |")
  })
})
