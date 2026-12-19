/** A cell's final status, read off its verification lines (ADR-0060 appendix §8). */
import * as Schema from "effect/Schema"
import { describe, expect, it } from "vitest"
import {
  type Answer,
  CELL_STATUSES,
  failing,
  finalStatusOf,
  junitOf,
  notCheckedOf,
  Verification,
  withNotChecked
} from "../src/verification.js"

const line = (answer: Answer, marks: { informative?: boolean; waived?: boolean; stated?: boolean } = {}) => ({ answer, ...marks })

describe("the final status of a cell that ran", () => {
  it("is pass where every line passes", () => {
    expect(finalStatusOf([line("pass"), line("pass")])).toBe("pass")
  })

  it("is fail where one line fails and none is pending", () => {
    expect(finalStatusOf([line("pass"), line("fail"), line("not-checkable")])).toBe("fail")
  })

  it("is fail, still verifying where one line fails and another is pending", () => {
    expect(finalStatusOf([line("fail"), line("pending")])).toBe("fail, still verifying")
  })

  it("is ok so far where no line fails and one is pending", () => {
    expect(finalStatusOf([line("pass"), line("pending"), line("not-checkable")])).toBe("ok so far")
  })

  it("is unverified where no line fails or is pending and one is not checkable", () => {
    expect(finalStatusOf([line("pass"), line("not-checkable")])).toBe("unverified")
  })

  it("is not failed by a waived or an informative failure", () => {
    expect(finalStatusOf([line("pass"), line("fail", { waived: true }), line("fail", { informative: true })]))
      .toBe("pass")
  })

  it("is unverified where no line decides it, a cell holding no line included", () => {
    expect(finalStatusOf([])).toBe("unverified")
    expect(finalStatusOf([line("pass", { informative: true }), line("fail", { waived: true })])).toBe("unverified")
    expect(finalStatusOf([line("fail", { stated: true })])).toBe("unverified")
  })

  it("is pass, with stated differences where every deciding line passes beside a stated failure", () => {
    expect(finalStatusOf([line("pass"), line("fail", { stated: true })])).toBe("pass, with stated differences")
  })

  it("is fail where a deciding line fails beside a stated failure", () => {
    expect(finalStatusOf([line("fail"), line("fail", { stated: true })])).toBe("fail")
  })

  it("is a plain pass where the only marks are waived or informative ones", () => {
    expect(finalStatusOf([line("pass"), line("fail", { waived: true }), line("pass", { stated: true })])).toBe("pass")
  })

  it("is decided by none of its not-checked lines: pass beside a passing line, unverified alone", () => {
    expect(finalStatusOf([line("pass"), line("not-checked"), line("not-checked")])).toBe("pass")
    expect(finalStatusOf([line("not-checked")])).toBe("unverified")
    expect(finalStatusOf([line("pass"), line("not-checked"), line("not-checkable")])).toBe("unverified")
  })
})

describe("the lines of a lane that does not make some checks", () => {
  const notChecked = new Map([["records", "no record source"], ["drain", "no drain view"]])

  it("are one not-checked line per such name, in the place of its first, whatever its lines answered", () => {
    const lines: ReadonlyArray<Verification> = [
      { name: "call", source: "interpreter", answer: "pass" },
      { name: "records", source: "records-judge", answer: "fail", message: "none", detail: { seen: "none" } },
      { name: "records", source: "records-judge", answer: "fail", message: "known bug", waived: true },
      { name: "audit", source: "rfc audit", answer: "pass" }
    ]
    expect(notCheckedOf(lines, notChecked)).toEqual([
      { name: "call", source: "interpreter", answer: "pass" },
      { name: "records", source: "records-judge", answer: "not-checked", message: "no record source" },
      { name: "audit", source: "rfc audit", answer: "pass" }
    ])
  })

  it("list each such name no line holds once the scope landed, the lane its source", () => {
    const lines: ReadonlyArray<Verification> = [{ name: "call", source: "interpreter", answer: "pass" }]
    expect(withNotChecked(lines, notChecked).map((one) => [one.name, one.source, one.answer, one.message])).toEqual([
      ["call", "interpreter", "pass", undefined],
      ["records", "lane", "not-checked", "no record source"],
      ["drain", "lane", "not-checked", "no drain view"]
    ])
    expect(finalStatusOf(withNotChecked(lines, notChecked))).toBe("pass")
  })
})

describe("a verification line", () => {
  it("keeps a pack's own detail keys beside the four the site renders", () => {
    const decoded = Schema.decodeUnknownSync(Verification)({
      name: "call",
      source: "interpreter",
      answer: "fail",
      detail: { step: "s3", expected: "180", seen: "183", side: "sut", anchor: "B1 INVITE" }
    })
    expect(decoded.detail).toEqual({ step: "s3", expected: "180", seen: "183", side: "sut", anchor: "B1 INVITE" })
  })

  it("refuses an answer outside the five", () => {
    expect(() => Schema.decodeUnknownSync(Verification)({ name: "call", source: "interpreter", answer: "skipped" }))
      .toThrow()
  })
})

describe("a cell status in a JUnit report", () => {
  it("fails a fail, errs an unverified cell and one that could not be driven, skips one that did not run", () => {
    expect(CELL_STATUSES.map((status) => [status, junitOf(status)])).toEqual([
      ["pass", "passed"],
      ["pass, with stated differences", "passed"],
      ["fail", "failure"],
      ["fail, still verifying", "open"],
      ["ok so far", "open"],
      ["unverified", "error"],
      ["error", "error"],
      ["excluded", "skipped"],
      ["not runnable", "skipped"],
      ["not ported", "skipped"]
    ])
  })
})

describe("the lines failing a cell", () => {
  it("are its failures, a waived, informative or stated one aside", () => {
    const lines = [
      { name: "call", answer: "pass" as const },
      { name: "cdr", answer: "fail" as const },
      { name: "rfc-audit", answer: "fail" as const, waived: true },
      { name: "sti", answer: "fail" as const, informative: true },
      { name: "call", answer: "fail" as const, stated: true },
      { name: "cleanup", answer: "not-checkable" as const }
    ]
    expect(failing(lines).map((line) => line.name)).toEqual(["cdr"])
  })
})
