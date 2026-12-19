/**
 * The lines a cell's verdict states where its lane wrote none: a leg claimed
 * by arrival order in place of its position claim is a `claim` line, read off
 * the verdict's `arrival_claims`.
 */
import { describe, expect, it } from "vitest"
import { type Bundle, Verification } from "@sip/contracts"
import { type CellReading, linesOf } from "../src/cell-lines.js"

const claim = (dialled: string): Bundle.ArrivalClaim => ({
  leg: "B",
  identity: "called-0-0",
  captured: "15550100",
  dialled
})

const readingOf = (verdict: Bundle.RunVerdict): CellReading => ({
  passed: verdict.status === "ok",
  verdict,
  audit: null,
  unaudited: null,
  charged: [],
  answered: null,
  restated: null
})

describe("a leg claimed by arrival", () => {
  it("that the system dialled at the captured user is an informative pass naming it", () => {
    const lines = linesOf(readingOf({ case: "c", lane: "l", status: "ok", arrival_claims: [claim("15550100")] }))
    expect(lines).toEqual([
      { name: "call", source: "interpreter", answer: "pass" },
      {
        name: "claim",
        source: "interpreter",
        answer: "pass",
        message: "leg B claimed by arrival order, dialled at user \"15550100\" as the capture shows",
        detail: { expected: "15550100", seen: "15550100" },
        informative: true
      }
    ])
    expect(Verification.finalStatusOf(lines)).toBe("pass")
  })

  it("that the system dialled at another user fails its own line, naming both", () => {
    const failure = {
      failure: "dialled-user-differs",
      leg: "B",
      identity: "called-0-0",
      captured: "15550100",
      dialled: "15559999"
    } as const
    const lines = linesOf(readingOf({
      case: "c",
      lane: "l",
      status: "failed",
      failures: [failure],
      arrival_claims: [claim("15559999")]
    }))
    expect(lines.map((line) => `${line.name} ${line.answer}`)).toEqual(["call fail", "claim fail"])
    expect(lines[1]).toEqual({
      name: "claim",
      source: "interpreter",
      answer: "fail",
      message: "leg B claimed by arrival order, dialled at user \"15559999\": the capture shows \"15550100\"",
      detail: { expected: "15550100", seen: "15559999" }
    })
    expect(Verification.finalStatusOf(lines)).toBe("fail")
  })
})
