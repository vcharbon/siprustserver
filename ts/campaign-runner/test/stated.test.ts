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

const UNJUDGED = { difference: "unjudged-header", reason: "a header the system does not process" }
const OWN_TAG = { difference: "own-option-tag", reason: "the system adds its own option tag" }

describe("the failures a lane states", () => {
  it("are a header check on a header it does not judge, its value or its presence, an item of it too", () => {
    const failures = [
      header("X-Example", "a", "absent"),
      header("X-Example", "present", "absent", 'step "s4"', "exists"),
      header("User-Agent", "a", "b"),
      { failure: "check-failed", site: 'step "s5"', field: "header(X-Example)[1]", op: "eq", expected: "a", observed: "b" }
    ]
    expect([...statedOf(LANE, failures)]).toEqual([[0, UNJUDGED], [1, UNJUDGED], [2, UNJUDGED], [3, UNJUDGED]])
  })

  it("are none on a judged header, letter case and a compact form aside, where no named difference holds", () => {
    const failures = [header("from", "a", "b"), header("m", "a", "b"), header("CONTACT", "present", "absent", 'step "s4"', "exists")]
    expect(statedOf(LANE, failures).size).toBe(0)
  })

  it("are none for any other failure: a start line, a dialled user, a datagram, a body", () => {
    const failures = [
      { failure: "check-failed", site: 'step "s3"', field: "status", op: "eq", expected: "180", observed: "183" },
      { failure: "check-failed", site: 'step "s3"', field: "ruri.userInfo", op: "eq", expected: "5551000", observed: "5552000" },
      { failure: "dialled-user-differs", leg: "b1", captured: "5551000", dialled: "5552000" },
      { failure: "unmatched-datagram", leg: "a1" },
      { failure: "check-failed", site: 'step "s3"', field: "header(X-Example)", op: "regex", expected: "a.*", observed: "b" }
    ]
    expect(statedOf(LANE, failures).size).toBe(0)
  })

  it("are a named difference where the system adds its tags to the rows the step states, folded", () => {
    expect([...statedOf(LANE, [header("Supported", "100rel, timer", "100rel, timer, replaces")])]).toEqual([[0, OWN_TAG]])
    const rows = [header("Supported", "100rel", "100rel, timer, replaces"), header("k", "timer", "100rel, timer, replaces")]
    expect([...statedOf(LANE, rows)]).toEqual([[0, OWN_TAG], [1, OWN_TAG]])
  })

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

  it("state a header a class of the lane holds as that class, for its reason, and any other unjudged one as unjudged-header", () => {
    const advertised = { name: "stack-advertisement", headers: new Set(["accept", "allow-events"]), reason: "an advertisement the stack owns" }
    const lane = { ...LANE, classes: [advertised] }
    const failures = [header("Accept", "application/sdp", "absent"), header("u", "refer", "absent"), header("X-Example", "a", "absent")]
    const ADVERTISED = { difference: "stack-advertisement", reason: "an advertisement the stack owns" }
    expect([...statedOf(lane, failures)]).toEqual([[0, ADVERTISED], [1, ADVERTISED], [2, UNJUDGED]])
  })

  it("are none on a lane stating no difference, whatever the header", () => {
    expect(statedOf(LaneDifferences.NONE, [header("X-Example", "a", "absent"), header("Supported", "a", "a, replaces")]).size).toBe(0)
  })
})
