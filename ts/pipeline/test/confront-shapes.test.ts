/**
 * The shape of a request whose CSeq number breaks its dialog's sequence
 * (RFC 3261 §12.2.1.1), read off the detail line the interpreter states.
 */
import { Bundle, Pivot } from "@sip/contracts"
import { describe, expect, it } from "vitest"
import { confrontShapes } from "../src/confront.js"

/** A document with no step: every datagram is outside its script. */
const PIVOT = Pivot.decodePivotSync({
  pivot_version: 3,
  case: { id: "c", title: "t", family: "f", variant: "repro", origin: "authored", lanes: {} },
  identities: [],
  calls: [],
  endpoints: [],
  actors: [],
  legs: [],
  flow: [],
  timing: { expect_budget_ms: 1000, settle_budget_ms: 1000 }
})

/** The verdict of a run that took an INFO of CSeq 3 on leg A, reported with `detail`. */
const infoReported = (detail: string) =>
  Bundle.decodeRunVerdictSync({
    case: "c",
    lane: "hosted",
    status: "failed",
    failures: [{ failure: "unexpected-datagram", leg: "A", arrived: { kind: "request", method: "INFO", cseq: 3 }, detail }]
  })

/** Leg A's answer to that INFO. */
const ANSWERED = Bundle.decodeRecordedMessageSync({
  seq: 1,
  dir: "out",
  at_us: 1000,
  raw: "SIP/2.0 200 OK\r\nCall-ID: c1\r\nFrom: <sip:sys@192.0.2.1>;tag=sys-tag\r\nTo: <sip:alice@192.0.2.2>;tag=a1\r\nCSeq: 3 INFO\r\nContent-Length: 0\r\n\r\n"
})

describe("a request answered under a CSeq out of its dialog's sequence", () => {
  it.each([
    ["cseq-backwards", "INFO CSeq 3 goes backwards on From-tag sys-tag (last remote CSeq 5)"],
    ["cseq-skip", "INFO CSeq 3 skips on From-tag sys-tag (last remote CSeq 1)"]
  ])("is a serviced stray whose action is %s", (action, detail) => {
    const { probes } = confrontShapes({ pivot: PIVOT, verdict: infoReported(detail), recordings: new Map([["A", [ANSWERED]]]) })
    expect(probes.map((at) => at.probe)).toEqual([
      {
        kind: "shape",
        step: "",
        shapeKind: { shape: "serviced-stray", method: "INFO", action },
        scope: undefined,
        stray: { leg: "A", cseq: 3 }
      }
    ])
  })
})
