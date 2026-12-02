/**
 * A lane's `[differences]` table: the headers it judges and the reason for
 * every other one, its named design differences and the shapes of case it
 * leaves out, read with header names canonical; a table that does not hold
 * refuses the lane file, naming the dotted key.
 */
import * as Result from "effect/Result"
import { describe, expect, it } from "vitest"
import * as Lane from "../src/lane.js"
import * as LaneDifferences from "../src/lane-differences.js"

const SIMULATED = (extra: string): string => `schema = "lane.v1"\nclock = "simulated"\n${extra}\n`

const JUDGED = `[differences]\njudged_headers = ["From", "To", "Supported"]\nunjudged = "a header the system does not process"\n`

const NAMED = `[[differences.named]]\nname = "own-option-tag"\nheader = "k"\nadds = ["replaces"]\nreason = "the system adds its own option tag"\n`

const parsed = (text: string) => Lane.parse("lanes/one.toml", text)

const reasonOf = (text: string): string | undefined => {
  const result = parsed(text)
  return Result.isFailure(result) ? result.failure.reason : undefined
}

const differencesOf = (text: string): LaneDifferences.Differences => {
  const result = parsed(text)
  if (Result.isFailure(result)) throw new Error(result.failure.reason)
  return LaneDifferences.differencesOf(result.success.differences)
}

describe("a lane's stated differences", () => {
  it("read its judged headers and its named differences canonical, a compact form as its full name", () => {
    const read = differencesOf(SIMULATED(JUDGED + NAMED))
    expect([...read.judged ?? []]).toEqual(["from", "to", "supported"])
    expect(read.unjudged).toBe("a header the system does not process")
    expect(read.named).toEqual([{ name: "own-option-tag", header: "supported", adds: ["replaces"], reason: "the system adds its own option tag" }])
  })

  it("judge every header where the lane states no table, and leave nothing out", () => {
    expect(differencesOf(SIMULATED(""))).toEqual(LaneDifferences.NONE)
  })

  it("read a shape of case the lane leaves out, with its reason", () => {
    const read = differencesOf(SIMULATED(`[[differences.leaves_out]]\nshape = "invite-resent-after-challenge"\nreason = "not a goal of the lane"\n`))
    expect(read.leavesOut).toEqual([{ shape: "invite-resent-after-challenge", reason: "not a goal of the lane" }])
    expect(read.judged).toBeUndefined()
  })

  it("refuse judged headers stated with no reason for the others, and a reason with no judged headers", () => {
    expect(reasonOf(SIMULATED(`[differences]\njudged_headers = ["From"]\n`))).toMatch(/^differences\.unjudged: /)
    expect(reasonOf(SIMULATED(`[differences]\nunjudged = "why"\n`))).toMatch(/^differences\.judged_headers: /)
  })

  it("refuse a judged header stated twice, letter case and compact form aside", () => {
    expect(reasonOf(SIMULATED(`[differences]\njudged_headers = ["Supported", "k"]\nunjudged = "why"\n`)))
      .toBe("differences.judged_headers: k stands twice (supported)")
  })

  it("refuse a named difference on a header the lane does not judge, and a name stated twice", () => {
    expect(reasonOf(SIMULATED(`[differences]\njudged_headers = ["From"]\nunjudged = "why"\n${NAMED}`)))
      .toBe("differences.named[0]: k is not in judged_headers: a difference on it is the unjudged-header class's")
    expect(reasonOf(SIMULATED(JUDGED + NAMED + NAMED))).toBe("differences.named: own-option-tag stands twice")
  })

  it("refuse a shape the base does not read, a shape twice, a header name that is no token and a named difference adding nothing", () => {
    expect(reasonOf(SIMULATED(`[[differences.leaves_out]]\nshape = "a-forked-call"\nreason = "why"\n`)))
      .toMatch(/^differences\.leaves_out\[0\]\.shape: /)
    const left = `[[differences.leaves_out]]\nshape = "invite-resent-after-challenge"\nreason = "why"\n`
    expect(reasonOf(SIMULATED(left + left))).toBe("differences.leaves_out: invite-resent-after-challenge stands twice")
    expect(reasonOf(SIMULATED(`[differences]\njudged_headers = ["Bad Name"]\nunjudged = "why"\n`)))
      .toMatch(/^differences\.judged_headers\[0\]: /)
    expect(reasonOf(SIMULATED(JUDGED + NAMED.replace(`adds = ["replaces"]`, "adds = []")))).toMatch(/^differences\.named\[0\]\.adds: /)
  })
})
