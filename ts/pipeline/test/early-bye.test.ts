/**
 * The case-document tier on a BYE a party sends before its leg's dialog is
 * confirmed (RFC 3261 §15): the caller may end an early dialog with one, the
 * callee must not, so a document scripting the callee's is refused.
 */
import { type Call, Tokens, type Flow } from "@sip/contracts"
import { describe, expect, it } from "vitest"
import { ofDocument } from "../src/document-facts.js"
import { DOCUMENT_RULES } from "../src/document-rules.js"

const TOKEN = "source-callee-bye-on-early-dialog"

const DELAY: Flow.Delay = {
  ms: 0,
  from: Tokens.anchorToken({ _tag: "trigger" }),
  compressible: true,
  timer_linked: false
}

const step = (id: string, leg: string, op: "send" | "expect", msg: Flow.Step["msg"]): Flow.Step => ({
  id,
  leg,
  op,
  msg,
  delay: DELAY
})

const request = (id: string, leg: string, op: "send" | "expect", method: string) => step(id, leg, op, { method })
const response = (id: string, leg: string, op: "send" | "expect", status: number, method: string) =>
  step(id, leg, op, { status, "cseq-method": method })

/** Alice on leg A calls Bob on leg B, and Bob rings. */
const ringing: ReadonlyArray<Flow.Step> = [
  request("s1", "A", "send", "INVITE"),
  request("s2", "B", "expect", "INVITE"),
  response("s3", "B", "send", 180, "INVITE"),
  response("s4", "A", "expect", 180, "INVITE")
]

const CALLS: ReadonlyArray<Call.Call> = [{
  id: "c1",
  caller_leg: "A",
  attempts: [{ branch: 0, position: 0, leg: "B", callee: { identity: "called-0-0" } }]
}]

/** Every case-document token the pipeline's own rules refuse `flow` under. */
const refusedUnder = (flow: ReadonlyArray<Flow.Step>): ReadonlyArray<string> => {
  const input = { capture: "early-bye.pcap", caseId: "early-bye-1", flow, calls: CALLS, document: ofDocument({ flow, calls: CALLS }) }
  return DOCUMENT_RULES.flatMap((rule) => (rule.refuses(input) === undefined ? [] : [rule.id]))
}

describe("a BYE a party sends on an early dialog", () => {
  it("refuses the callee's, sent before any 2xx it answered the INVITE with", () => {
    expect(refusedUnder([
      ...ringing,
      request("s5", "B", "send", "BYE"),
      response("s6", "B", "expect", 200, "BYE")
    ])).toContain(TOKEN)
  })

  it("names the leg and the step of the callee's BYE in its finding", () => {
    const flow = [...ringing, request("s5", "B", "send", "BYE")]
    const input = { capture: "early-bye.pcap", caseId: "early-bye-1", flow, calls: CALLS, document: ofDocument({ flow, calls: CALLS }) }
    const rule = DOCUMENT_RULES.find((r) => r.id === TOKEN)
    expect(rule?.refuses(input)?.line).toBe(
      `early-bye.pcap: case 'early-bye-1' EXCLUDED ${TOKEN} — leg B step s5 sends a BYE before any 2xx it answered the INVITE with`
    )
  })

  it("leaves the caller's alone", () => {
    expect(refusedUnder([
      ...ringing,
      request("s5", "A", "send", "BYE"),
      response("s6", "A", "expect", 200, "BYE")
    ])).not.toContain(TOKEN)
  })

  it("leaves alone the BYE the system sends Bob on his early dialog", () => {
    expect(refusedUnder([
      ...ringing,
      request("s5", "B", "expect", "BYE"),
      response("s6", "B", "send", 200, "BYE")
    ])).not.toContain(TOKEN)
  })

  it("leaves the callee's alone once it answered the INVITE with a 2xx", () => {
    expect(refusedUnder([
      ...ringing,
      response("s5", "B", "send", 200, "INVITE"),
      response("s6", "A", "expect", 200, "INVITE"),
      request("s7", "A", "send", "ACK"),
      request("s8", "B", "expect", "ACK"),
      { ...request("s9", "B", "send", "BYE"), in_dialog: true }
    ])).not.toContain(TOKEN)
  })

  it("is not cleared by a 2xx the callee sent to another request than the INVITE", () => {
    expect(refusedUnder([
      ...ringing,
      request("s5", "B", "expect", "UPDATE"),
      response("s6", "B", "send", 200, "UPDATE"),
      request("s7", "B", "send", "BYE")
    ])).toContain(TOKEN)
  })
})
