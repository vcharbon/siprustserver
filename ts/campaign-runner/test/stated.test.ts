/**
 * Which verdict failures a lane's differences state: a header check on a
 * header the lane does not judge, of any op the checks state (a value, a
 * presence); on a judged header, only a named difference whose list adds
 * the tokens it names to every token the step's failing rows state. Every
 * other failure stays a failure.
 */
import { LaneDifferences } from "@sip/rig"
import { describe, expect, it } from "vitest"
import { statedOf } from "../src/stated.js"

const LANE: LaneDifferences.Differences = {
  judged: new Set(["from", "to", "supported", "contact"]),
  unjudged: "a header the system does not process",
  classes: [],
  named: [{ name: "own-option-tag", header: "supported", adds: ["replaces"], reason: "the system adds its own option tag" }],
  leavesOut: []
}

const header = (name: string, expected: string, observed: string, site = 'step "s3"', op = "eq") => ({
  failure: "check-failed",
  site,
  field: `header(${name})`,
  op,
  expected,
  observed
})

const OWN_TAG = { difference: "own-option-tag", reason: "the system adds its own option tag" }

describe("the failures a lane states", () => {

  it("are none where the system's list lacks a token the step states, adds one the difference does not name, or adds none", () => {
    expect(statedOf(LANE, [header("Supported", "100rel, timer", "100rel, replaces")]).size).toBe(0)
    expect(statedOf(LANE, [header("Supported", "100rel", "100rel, replaces, path")]).size).toBe(0)
    expect(statedOf(LANE, [header("Supported", "100rel, timer", "timer, 100rel")]).size).toBe(0)
    expect(statedOf(LANE, [header("Supported", "100rel", "absent")]).size).toBe(0)
    expect(statedOf(LANE, [header("Supported", "present", "absent", 'step "s3"', "exists")]).size).toBe(0)
  })

  it("read the rows of one step alone: a row of another step neither explains a token nor withholds one", () => {
    const explained = [
      header("Supported", "100rel", "100rel, timer, replaces"),
      header("Supported", "timer", "100rel, timer, replaces", 'step "s9"')
    ]
    expect(statedOf(LANE, explained).size).toBe(0)
    const withheld = [
      header("Supported", "100rel, timer", "100rel, timer, replaces"),
      header("Supported", "path", "100rel, timer, replaces", 'step "s9"')
    ]
    expect([...statedOf(LANE, withheld)]).toEqual([[0, OWN_TAG]])
  })
})
