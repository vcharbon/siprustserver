/**
 * `source-step-unsendable` read off a document's lint report: a rule of the
 * stack's builder charging a step refuses the case where the step is a send,
 * and never where it is an expect; a report saying the lint could not read the
 * document is no refusal but the case's error.
 */
import { type Lint, Tokens, type Flow } from "@sip/contracts"
import { describe, expect, it } from "vitest"
import { ofDocument } from "../src/document-facts.js"
import { STEP_UNSENDABLE, STEP_UNSENDABLE_RULE, unreadOf } from "../src/unsendable.js"

const DELAY: Flow.Delay = {
  ms: 0,
  from: Tokens.anchorToken({ _tag: "trigger" }),
  compressible: true,
  timer_linked: false
}

/** Alice on leg A sends the INVITE, Bob on leg B expects it. */
const FLOW: ReadonlyArray<Flow.Step> = [
  { id: "s1", leg: "A", op: "send", msg: { method: "INVITE" }, delay: DELAY },
  { id: "s2", leg: "B", op: "expect", msg: { method: "INVITE" }, delay: DELAY }
]

const charging = (rule: string, step: string): Lint.Report => ({
  diagnostics: [{ rule, severity: "error", path: `flow[id:${step}]`, message: `${rule} at ${step}`, hint: "" }]
})

/** The finding the rule makes of `FLOW` under `lint`. */
const findingUnder = (lint: Lint.Report) =>
  STEP_UNSENDABLE_RULE.refuses({
    capture: "u.pcap",
    caseId: "u-1",
    flow: FLOW,
    calls: [],
    document: ofDocument({ flow: FLOW, calls: [] }),
    lint
  })

describe("a step its party's stack cannot build", () => {
  it.each(["ref/addr-unreadable", "ref/addr-tagged", "prack/no-reliable-provisional", "send/header-unreadable"])(
    "refuses a send %s charges",
    (rule) => {
      expect(findingUnder(charging(rule, "s1"))?.line).toBe(
        `u.pcap: case 'u-1' EXCLUDED ${STEP_UNSENDABLE} — leg A step s1 cannot be built [${rule}]: ${rule} at s1`
      )
    }
  )

  it("never charges an expect", () => {
    expect(findingUnder(charging("ref/addr-unreadable", "s2"))).toBeUndefined()
  })

  it("ignores a rule that states no builder refusal", () => {
    expect(findingUnder(charging("in-dialog/missing", "s1"))).toBeUndefined()
  })

  it("reads a schema diagnostic as the document unread, not as a refusal", () => {
    const unread = charging("schema/parse", "s1")
    expect(findingUnder(unread)).toBeUndefined()
    expect(unreadOf(unread)).toBe("the lint could not read the document: schema/parse: schema/parse at s1")
  })
})
