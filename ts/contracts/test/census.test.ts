/** A census report as `sipflow --rfc-census` writes it, decoded under the strict options. */
import { describe, expect, it } from "vitest"
import { decodeCensusReportSync, measuredRules } from "../src/census.js"

const report = {
  documents: 1,
  groups: 1,
  legs: 1,
  messages: 3,
  rules: { "no-200-after-cancel": { hits: 0, documents: 0, occasions: 1, decided: 1, by_role: {}, relayed: 0, buckets: {} } },
  hits: [],
  failures: []
}

describe("a census report", () => {
  it("names a rule the sweep does not run with why, and measures it nowhere", () => {
    const decoded = decodeCensusReportSync({ ...report, deactivated: { "tag-consistency": "the wire cannot tell" } })
    expect(decoded.deactivated).toEqual({ "tag-consistency": "the wire cannot tell" })
    expect(measuredRules(decoded).has("tag-consistency")).toBe(false)
  })

  it("refuses a deactivated entry naming no rule of the validator", () => {
    expect(() => decodeCensusReportSync({ ...report, deactivated: { "no-such-rule": "off" } })).toThrow()
  })
})
