/**
 * The ready classifier over the generic rows: a probe of a cell is named by the
 * generic row the cell's facts admit and classed by its lane's list; a lane
 * with no list leaves every named probe unlisted, and a probe no row names is
 * unknown.
 */
import type { LanePolicy } from "@sip/delta-rules/lane-lists"
import type { Classifier, Probe } from "@sip/pipeline"
import { describe, expect, it } from "vitest"
import { cellClassifierOf, classifierFor, RFC_ROW_IDS, whyOf } from "../src/classifier.js"
import { RFC_ROWS } from "../src/sections.js"

const step = (id: string, leg: string, op: "send" | "expect", over: Partial<Classifier.DocumentStep>): Classifier.DocumentStep =>
  ({ id, leg, op, auto: false, optional: false, inDialog: true, ...over })

/**
 * Bob releases the call, Alice's BYE crosses the system's, and the capture
 * relays both answers end to end; in the run, the system answers Bob's BYE 200.
 */
const crossedTeardown: Classifier.CaseContext = {
  pack: undefined,
  document: {
    unackedFinals: [],
    calls: 1,
    attempts: [{ call: "c1", callerLeg: "A", leg: "B", status: 200 }],
    steps: [
      step("s19", "B", "send", { method: "BYE" }),
      step("s21", "A", "expect", { method: "BYE" }),
      step("s22", "A", "send", { method: "BYE" }),
      step("s23", "B", "expect", { method: "BYE" }),
      step("s24", "B", "send", { status: 481, cseqMethod: "BYE" }),
      step("s25", "A", "expect", { status: 481, cseqMethod: "BYE" }),
      step("s26", "A", "send", { status: 501, cseqMethod: "BYE" }),
      step("s27", "B", "expect", { status: 501, cseqMethod: "BYE" })
    ]
  },
  run: {
    messages: 8,
    legs: 2,
    legsTornDownBySystem: 1,
    sentRSeqs: new Map(),
    openers: new Map(),
    receptions: new Map([["B", [{ status: 200, cseqMethod: "BYE", cseq: 2 }]]]),
    sent: new Map([["B", [{ step: "s19", method: "BYE", cseqMethod: "BYE", cseq: 2 }]]]),
    byeAheadOfInviteFinal: new Set()
  }
}

const turned200 = (captured: number, at: string): Probe.Probe => ({
  kind: "shape",
  step: at,
  shapeKind: { shape: "status-substitution", captured, observed: 200 },
  scope: { kind: "response", status: 200, cseqMethod: "BYE" }
})

const missingBye: Probe.Probe = { kind: "shape", step: "s23", shapeKind: { shape: "missing-message", method: "BYE" }, scope: undefined }

const ROW = "bye-teardown-cross-answered-locally"

const accepting = (...rules: ReadonlyArray<string>): LanePolicy => ({
  lane: "sbc",
  accepted: new Map(rules.map((rule) => [rule, { rule }])),
  knownBug: new Map()
})

describe("the ready classifier", () => {
  it("names each probe of the crossed teardown by the generic row, accepted where the lane lists it", () => {
    const classify = cellClassifierOf(accepting(ROW))(crossedTeardown)
    expect([turned200(481, "s25"), turned200(501, "s27"), missingBye].map(classify)).toEqual([
      { class: "accepted", rule: ROW, ticket: "" },
      { class: "accepted", rule: ROW, ticket: "" },
      { class: "accepted", rule: ROW, ticket: "" }
    ])
  })

  it("leaves a named probe unlisted on a lane whose list does not name its row, or that has none", () => {
    expect(cellClassifierOf(accepting("via-stack-owned"))(crossedTeardown)(missingBye)).toEqual({ class: "unlisted", rule: ROW, ticket: "" })
    expect(classifierFor(new Map([["sbc", accepting(ROW)]]))("simulated", crossedTeardown)(missingBye).class).toBe("unlisted")
    expect(classifierFor(new Map([["sbc", accepting(ROW)]]))("sbc", crossedTeardown)(missingBye).class).toBe("accepted")
  })

  it("names nothing where the cell's facts admit no row: a BYE missing at a step of no crossing", () => {
    const elsewhere: Probe.Probe = { ...missingBye, step: "s21" }
    expect(cellClassifierOf(accepting(ROW))(crossedTeardown)(elsewhere)).toEqual({ class: "unknown", rule: "", ticket: "" })
  })

  it("knows every generic row's id and its ruling", () => {
    expect([...RFC_ROW_IDS]).toEqual(RFC_ROWS.map((row) => row.id))
    expect(whyOf(ROW)).toBe(RFC_ROWS.find((row) => row.id === ROW)?.why)
    expect(whyOf("no-such-row")).toBeUndefined()
  })
})
