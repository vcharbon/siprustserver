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

const DIALOG = `"From", "To", "Call-ID", "CSeq"`

const JUDGED = `[differences]\njudged_headers = [${DIALOG}, "Supported"]\nunjudged = "a header the system does not process"\n`

const ADVERTISED = `[[differences.classes]]\nname = "stack-advertisement"\nheaders = ["Accept", "u"]\nreason = "an advertisement the stack owns"\n`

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
    expect([...read.judged ?? []]).toEqual(["from", "to", "call-id", "cseq", "supported"])
    expect(read.unjudged).toBe("a header the system does not process")
    expect(read.named).toEqual([{ name: "own-option-tag", header: "supported", adds: ["replaces"], reason: "the system adds its own option tag" }])
  })

  it("judge every header where the lane states no table, and leave nothing out", () => {
    expect(differencesOf(SIMULATED(""))).toEqual(LaneDifferences.NONE)
  })

  it("read the lane list its cells are classified by, a name of lower-case letters, digits and dashes, none where it names none", () => {
    expect(differencesOf(SIMULATED(`[differences]\ndelta_list = "sbc-lane"\n`)).deltaList).toBe("sbc-lane")
    expect(differencesOf(SIMULATED(JUDGED)).deltaList).toBeUndefined()
    expect(reasonOf(SIMULATED(`[differences]\ndelta_list = "../sbc"\n`))).toMatch(/^differences\.delta_list: /)
  })

  it("read a shape of case the lane leaves out, with its reason", () => {
    const read = differencesOf(SIMULATED(`[[differences.leaves_out]]\nshape = "invite-resent-after-challenge"\nreason = "not a goal of the lane"\n`))
    expect(read.leavesOut).toEqual([{ shape: "invite-resent-after-challenge", reason: "not a goal of the lane" }])
    expect(read.judged).toBeUndefined()
  })

  it("refuse judged headers stated with no reason for the others, and a reason with no judged headers", () => {
    expect(reasonOf(SIMULATED(`[differences]\njudged_headers = [${DIALOG}]\n`))).toMatch(/^differences\.unjudged: /)
    expect(reasonOf(SIMULATED(`[differences]\nunjudged = "why"\n`))).toMatch(/^differences\.judged_headers: /)
  })

  it("refuse judged headers that are empty or leave out one of the dialog's From, To, Call-ID and CSeq, a compact form counting", () => {
    expect(reasonOf(SIMULATED(`[differences]\njudged_headers = []\nunjudged = "why"\n`)))
      .toBe("differences.judged_headers: a lane judges the headers of the dialog: from, to, call-id, cseq are not judged")
    for (const left of ["From", "To", "Call-ID", "CSeq"]) {
      const judged = ["From", "To", "Call-ID", "CSeq"].filter((name) => name !== left).map((name) => `"${name}"`).join(", ")
      expect(reasonOf(SIMULATED(`[differences]\njudged_headers = [${judged}]\nunjudged = "why"\n`)))
        .toBe(`differences.judged_headers: a lane judges the headers of the dialog: ${left.toLowerCase()} is not judged`)
    }
    expect(reasonOf(SIMULATED(`[differences]\njudged_headers = ["f", "t", "i", "CSeq"]\nunjudged = "why"\n`))).toBeUndefined()
  })

  it("read a class of headers the lane does not judge, each header canonical, with its own reason", () => {
    const read = differencesOf(SIMULATED(JUDGED + ADVERTISED))
    expect(read.classes).toEqual([{ name: "stack-advertisement", headers: new Set(["accept", "allow-events"]), reason: "an advertisement the stack owns" }])
    expect(differencesOf(SIMULATED(JUDGED)).classes).toEqual([])
  })

  it("refuse a class with judged headers left unstated, on a judged header, a header in two classes, and a name another difference holds", () => {
    expect(reasonOf(SIMULATED(ADVERTISED))).toMatch(/^differences\.judged_headers: /)
    expect(reasonOf(SIMULATED(JUDGED + ADVERTISED.replace(`"Accept"`, `"k"`))))
      .toBe("differences.classes[0]: k is in judged_headers: a class holds headers the lane does not judge")
    const second = ADVERTISED.replace("stack-advertisement", "other").replace(`["Accept", "u"]`, `["allow-events"]`)
    expect(reasonOf(SIMULATED(JUDGED + ADVERTISED + second))).toBe("differences.classes[1]: allow-events stands in two classes")
    for (const name of ["unjudged-header", "own-option-tag"]) {
      expect(reasonOf(SIMULATED(JUDGED + NAMED + ADVERTISED.replace("stack-advertisement", name))))
        .toBe(`differences.classes[0]: ${name} names another difference`)
    }
    expect(reasonOf(SIMULATED(JUDGED + ADVERTISED.replace(`["Accept", "u"]`, "[]")))).toMatch(/^differences\.classes\[0\]\.headers: /)
  })

  it("refuse a judged header stated twice, letter case and compact form aside", () => {
    expect(reasonOf(SIMULATED(`[differences]\njudged_headers = [${DIALOG}, "Supported", "k"]\nunjudged = "why"\n`)))
      .toBe("differences.judged_headers: k stands twice (supported)")
  })

  it("refuse a named difference on a header the lane does not judge, and a name stated twice", () => {
    expect(reasonOf(SIMULATED(`[differences]\njudged_headers = [${DIALOG}]\nunjudged = "why"\n${NAMED}`)))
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
