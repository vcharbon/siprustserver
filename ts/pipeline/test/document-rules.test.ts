/**
 * The case-document tier's own decision: which charges its rules compute on an
 * assembled document.
 */
import { Tokens, type Call, type Flow } from "@sip/contracts"
import { describe, expect, it } from "vitest"
import { ofDocument } from "../src/document-facts.js"
import { DOCUMENT_RULES, type DocumentInput } from "../src/document-rules.js"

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

/** A callee answering the SUT's INVITE with no ACK captured, the ACK relayed on B. */
const unackedOnA: ReadonlyArray<Flow.FlowNode> = [
  step("s1", "A", "expect", { method: "INVITE" }),
  step("s2", "A", "send", { status: 200, "cseq-method": "INVITE" }),
  step("s3", "B", "send", { method: "ACK" })
]

const refusalOf = (id: string, input: DocumentInput): string | undefined =>
  DOCUMENT_RULES.find((rule) => rule.id === id)!.refuses(input)?.line

const input: DocumentInput = {
  capture: "capture_x.pcap.gz",
  caseId: "capture_x.pcap.gz-auto",
  flow: unackedOnA,
  calls: [],
  document: ofDocument({ flow: unackedOnA, calls: [] })
}

describe("a call that dials nobody for no stated reason", () => {
  const withCalls = (calls: ReadonlyArray<Call.Call>): DocumentInput => ({ ...input, calls })
  const attempt: Call.Attempt = { branch: 0, position: 0, leg: "B", callee: { identity: "called-0-0" } }
  const rule = DOCUMENT_RULES.find((r) => r.id === "source-dial-not-captured")

  it("is refused as unrunnable, naming the call", () => {
    expect(rule?.disposition).toBe("unrunnable")
    expect(refusalOf("source-dial-not-captured", withCalls([{ id: "c1", caller_leg: "A", attempts: [] }])))
      .toContain("call 'c1' (caller leg A) states no attempt, no refusal and no abandon")
  })

  it("is not one that dials, refuses or was abandoned", () => {
    for (
      const call of [
        { id: "c1", caller_leg: "A", attempts: [attempt] },
        { id: "c1", caller_leg: "A", attempts: [], refused: { step: "s2", evidence: "answered 403" } },
        { id: "c1", caller_leg: "A", attempts: [], abandoned: { step: "s2", evidence: "the caller cancelled" } }
      ] satisfies ReadonlyArray<Call.Call>
    ) {
      expect(refusalOf("source-dial-not-captured", withCalls([call]))).toBeUndefined()
    }
  })
})

describe("a 2xx the system under test took with no captured ACK", () => {
  it("is refused, naming the 2xx", () => {
    expect(refusalOf("source-ack-not-captured", input)).toContain("captured no ACK for it")
  })
})
