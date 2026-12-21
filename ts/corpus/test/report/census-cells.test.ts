/** Why a census report cannot answer a rule a replay is asked to draw its cells from. */
import { describe, expect, it } from "vitest"
import { ruleRefusal } from "../../src/report/census-cells.js"

const report = {
  rules: { "no-200-after-cancel": {} },
  deactivated: { "tag-consistency": "the wire cannot tell" }
}

describe("a census report's answer to a rule", () => {
  it("names a rule the sweep does not run as deactivated, with why", () => {
    expect(ruleRefusal(report, "tag-consistency")).toBe(
      "the census does not run \"tag-consistency\", deactivated: the wire cannot tell"
    )
  })

  it("names a rule it holds no tally of as never measured", () => {
    expect(ruleRefusal(report, "rport-echo")).toBe(
      "the census report never measured \"rport-echo\": it measured no-200-after-cancel"
    )
  })

  it("answers a rule it measured", () => {
    expect(ruleRefusal(report, "no-200-after-cancel")).toBeNull()
  })
})
