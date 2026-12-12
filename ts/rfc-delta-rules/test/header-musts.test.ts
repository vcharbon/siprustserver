/**
 * The messages an RFC MUST protects, read through a declaration that covers
 * them: a header the RFC requires stays a finding wherever the system leaves
 * it off, a header it marks not applicable wherever the system states it,
 * whether or not the header reached the system; the other side of the same
 * delta stays declarable.
 */
import { type Declaration, declarationOf, type HeaderDeltas, keyOfDeclaration } from "@sip/delta-rules/header-deltas"
import { headerProbe } from "@sip/delta-rules/test-probes"
import type { Probe } from "@sip/pipeline"
import { describe, expect, it } from "vitest"
import { headerPolicyWith } from "../src/header-policy.js"

const moved = (header: string, message: Declaration["message"]): Declaration => ({
  header,
  message,
  delta: "moved",
  reason: "the system states its own"
})

const DECLARED: HeaderDeltas = (() => {
  const declarations = [
    moved("Retry-After", { status: "5xx", method: "INVITE" }),
    moved("Allow", { status: "4xx", method: "OPTIONS" }),
    moved("Accept", { status: "4xx", method: "INVITE" }),
    moved("Allow", { request: "CANCEL" })
  ]
  return {
    sut: "solo",
    file: "solo.json",
    byKey: new Map(declarations.map((declaration) => [keyOfDeclaration(declaration), declaration])),
    policy: headerPolicyWith(() => false)
  }
})()

const answering = (status: number, cseqMethod: string): Probe.MsgScope => ({ kind: "response", status, cseqMethod })
const CANCEL: Probe.MsgScope = { kind: "request", method: "CANCEL", inDialog: false }

/** The header on the replay's message alone, never handed to the system. */
const statedOnly = (name: string, scope: Probe.MsgScope, value: string) => headerProbe({ name, scope, replayed: [value] })

/** The header on the capture's message alone, never handed to the system. */
const capturedOnly = (name: string, scope: Probe.MsgScope, value: string) => headerProbe({ name, scope, captured: [value] })

const declares = (probe: Probe.Probe): boolean => declarationOf(DECLARED, probe) !== undefined

describe("a moved header an RFC MUST requires", () => {
  it("stays a finding where the system's response leaves it off", () => {
    expect(declares(capturedOnly("Retry-After", answering(500, "INVITE"), "3"))).toBe(false)
    expect(declares(capturedOnly("Allow", answering(405, "OPTIONS"), "INVITE, ACK, BYE"))).toBe(false)
    expect(declares(capturedOnly("Accept", answering(415, "INVITE"), "application/sdp"))).toBe(false)
  })

  it("is declared where the system's response states it, or on a status of the class the MUST does not name", () => {
    expect(declares(statedOnly("Retry-After", answering(500, "INVITE"), "3"))).toBe(true)
    expect(declares(statedOnly("Allow", answering(405, "OPTIONS"), "INVITE, ACK, BYE"))).toBe(true)
    expect(declares(capturedOnly("Retry-After", answering(503, "INVITE"), "3"))).toBe(true)
    expect(declares(capturedOnly("Accept", answering(488, "INVITE"), "application/sdp"))).toBe(true)
  })
})

describe("a moved header an RFC marks not applicable on a CANCEL", () => {
  it("stays a finding where the system's CANCEL states it", () => {
    expect(declares(statedOnly("Allow", CANCEL, "INVITE, ACK"))).toBe(false)
  })

  it("is declared where the system's CANCEL leaves it off", () => {
    expect(declares(capturedOnly("Allow", CANCEL, "INVITE, ACK"))).toBe(true)
  })
})
