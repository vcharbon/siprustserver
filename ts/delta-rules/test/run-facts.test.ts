/**
 * The run facts a rule reads: each leg's received, sent and opening datagrams,
 * joined to a probe through the document step it rides.
 */
import type { Classifier } from "@sip/pipeline"
import { describe, expect, it } from "vitest"
import {
  handedInBefore,
  legRunFacts,
  openedBefore,
  openerValue,
  reasonsHandedIn,
  relaysOneHandedInReason,
  runFactsOf,
  sentBefore
} from "../src/run-facts.js"

const step = (id: string, leg: string): Classifier.DocumentStep =>
  ({ id, leg, op: "send", auto: false, optional: false, inDialog: false })

const DOCUMENT: Classifier.DocumentShape = {
  unackedFinals: [],
  calls: 1,
  steps: [step("s1", "A"), step("s2", "B"), step("s3", "B"), step("s4", "B"), step("s5", "A")],
  attempts: []
}

const ORIGIN = "o=bob 2808844564 2808844564 IN IP4 198.51.100.20"

const RUN: Classifier.RunShape = {
  messages: 9,
  legs: 2,
  legsTornDownBySystem: 0,
  sentRSeqs: new Map([["B", [4711, 4712]]]),
  openers: new Map([["A", [{ name: "f", value: "<sip:+15555550100@example.com>;tag=1" }]]]),
  receptions: new Map([
    ["A", [{ step: "s1", method: "INVITE", cseqMethod: "INVITE", origin: "o=alice 1 1 IN IP4 192.0.2.10" }]],
    ["B", [{ step: "s2", method: "INVITE", cseqMethod: "INVITE", origin: ORIGIN }, { step: "s4", method: "ACK", cseqMethod: "ACK" }]]
  ]),
  sent: new Map([
    ["B", [
      { step: "s3", status: 183, cseqMethod: "INVITE" },
      { status: 100, cseqMethod: "INVITE" },
      { step: "s4", status: 200, cseqMethod: "INVITE" },
      { step: "s9", status: 200, cseqMethod: "BYE" }
    ]]
  ]),
  byeAheadOfInviteFinal: new Set()
}

const FACTS = runFactsOf(RUN, DOCUMENT)

describe("a leg's run facts", () => {
  it("join a step to the leg it rides, with everything the leg's actor received, sent and opened with", () => {
    const b = legRunFacts(FACTS, "s3")!
    expect(b.leg).toBe("B")
    expect(b.received.map((r) => r.step)).toEqual(["s2", "s4"])
    expect(b.sent).toHaveLength(4)
    expect(b.sentRSeqs).toEqual([4711, 4712])
    expect(b.opener).toEqual([])
  })

  it("are empty lists on a leg that recorded nothing, and none for a step the document does not state", () => {
    expect(legRunFacts(FACTS, "s1")).toMatchObject({ leg: "A", sent: [], sentRSeqs: [] })
    expect(legRunFacts(FACTS, "s99")).toBeUndefined()
  })
})

describe("the dialog-creating INVITE", () => {
  it("states a header's value under its canonical name, compact forms read in full", () => {
    expect(openerValue(FACTS, "s5", "from")).toBe("<sip:+15555550100@example.com>;tag=1")
    expect(openerValue(FACTS, "s5", "to")).toBeUndefined()
    expect(openerValue(FACTS, "s2", "from")).toBeUndefined()
  })
})

describe("the description that opens a leg's session", () => {
  it("is the first the leg's actor received, where it is not the step's own", () => {
    expect(openedBefore(FACTS, "s4")?.origin).toBe(ORIGIN)
    expect(openedBefore(FACTS, "s2")).toBeUndefined()
  })
})

describe("what a leg sent before a step", () => {
  it("is every datagram attributed to an earlier step of the document, unattributed and unknown steps left out", () => {
    expect(sentBefore(FACTS, "s4").map((r) => r.status)).toEqual([183])
    expect(sentBefore(FACTS, "s3")).toEqual([])
    expect(sentBefore(FACTS, "s99")).toEqual([])
  })
})

describe("a Reason a caller handed in", () => {
  const HANDED = ['Q.850;cause=16;text="Normal call clearing"', "SIP;cause=487"]
  /** The caller on A, whose call rang B; a third party on C. The system's CANCEL reaches B at s6, at 5 s. */
  const ATTEMPTED: Classifier.DocumentShape = {
    ...DOCUMENT,
    steps: [...DOCUMENT.steps, step("s6", "B"), step("s7", "C")],
    attempts: [{ call: "c1", callerLeg: "A", leg: "B" }]
  }
  /** The caller's CANCEL leaves at `cancelAt` (4.9 s), or at a time the wire omits, with `handed`; she sends an INFO and C a BYE before it. */
  const handing = (cancelAt: number | "untimed" = 4_900_000, attempted = ATTEMPTED, handed = HANDED) =>
    runFactsOf({
      ...RUN,
      receptions: new Map([["B", [{ step: "s6", method: "CANCEL", cseqMethod: "CANCEL", atUs: 5_000_000 }]]]),
      sent: new Map([
        ["A", [
          { method: "INFO", cseqMethod: "INFO", reason: ["SIP;cause=200"], atUs: 1_000_000 },
          { method: "CANCEL", cseqMethod: "CANCEL", reason: handed, ...(cancelAt === "untimed" ? {} : { atUs: cancelAt }) }
        ]],
        ["C", [{ step: "s7", method: "BYE", cseqMethod: "BYE", reason: ["Q.850;cause=31"], atUs: 2_000_000 }]]
      ])
    }, attempted)

  it("is read off the requests of the named methods the caller whose call rang the step's leg sent before it", () => {
    expect(reasonsHandedIn(handing(), "s6", ["CANCEL", "BYE"])).toEqual([HANDED])
    expect(reasonsHandedIn(handing(5_000_000), "s6", ["CANCEL", "BYE"])).toEqual([HANDED])
  })

  it("is none from a third party, after the step's request, where no attempt names the leg, or a time is missing", () => {
    expect(reasonsHandedIn(handing(5_000_001), "s6", ["CANCEL", "BYE"])).toEqual([])
    expect(reasonsHandedIn(handing(4_900_000, { ...ATTEMPTED, attempts: [] }), "s6", ["CANCEL", "BYE"])).toEqual([])
    expect(handedInBefore(handing("untimed"), "s6", ["CANCEL"])).toBeUndefined()
    expect(handedInBefore(handing(4_900_000, { ...ATTEMPTED, attempts: [] }), "s6", ["CANCEL"])).toBeUndefined()
  })

  it("is relayed whole by the same items in any order, never by fewer, more or changed ones", () => {
    expect(relaysOneHandedInReason(handing(), "s6", ["CANCEL"], [...HANDED].reverse())).toBe(true)
    expect(relaysOneHandedInReason(handing(), "s6", ["CANCEL"], [HANDED[0]!])).toBe(false)
    expect(relaysOneHandedInReason(handing(), "s6", ["CANCEL"], [...HANDED, "Q.850;cause=16"])).toBe(false)
    expect(relaysOneHandedInReason(handing(), "s6", ["CANCEL"], ["Q.850;cause=16", "SIP;cause=487"])).toBe(false)
    expect(relaysOneHandedInReason(handing(), "s6", ["CANCEL"], [])).toBe(false)
    expect(relaysOneHandedInReason(handing(), "s6", ["BYE"], ["Q.850;cause=31"])).toBe(false)
  })

  it("is relayed whole by one line where the caller repeated it byte for byte, never where the two differ", () => {
    const twice = [HANDED[0]!, HANDED[0]!]
    expect(relaysOneHandedInReason(handing(4_900_000, ATTEMPTED, twice), "s6", ["CANCEL"], [HANDED[0]!])).toBe(true)
    expect(relaysOneHandedInReason(handing(4_900_000, ATTEMPTED, twice), "s6", ["CANCEL"], twice)).toBe(true)
    const near = [HANDED[0]!, 'Q.850;cause=16;text="Normal call  clearing"']
    expect(relaysOneHandedInReason(handing(4_900_000, ATTEMPTED, near), "s6", ["CANCEL"], [HANDED[0]!])).toBe(false)
  })
})
