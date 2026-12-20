/**
 * The facts the generic rows read, each off a document (and a run where it
 * reads one): what it names, and the neighbouring ladder it leaves out.
 */
import { documentReadingOf } from "@sip/delta-rules/document-reading"
import type { Classifier } from "@sip/pipeline"
import { describe, expect, it } from "vitest"
import {
  teardownCrossAnswerSteps,
  teardownCrossRelaySteps} from "../src/facts.js"

const step = (id: string, leg: string, op: "send" | "expect", over: Partial<Classifier.DocumentStep>): Classifier.DocumentStep =>
  ({ id, leg, op, auto: false, optional: false, inDialog: false, ...over })

const documentOf = (
  steps: ReadonlyArray<Classifier.DocumentStep>,
  attempts: ReadonlyArray<Classifier.DocumentAttempt> = []
): Classifier.DocumentShape => ({ unackedFinals: [], calls: 1, steps, attempts })

const read = (steps: ReadonlyArray<Classifier.DocumentStep>, attempts: ReadonlyArray<Classifier.DocumentAttempt> = []) =>
  documentReadingOf(documentOf(steps, attempts))






describe("a teardown whose two BYEs cross on a leg (RFC 3261 §15, §15.1.2)", () => {
  const callAB: ReadonlyArray<Classifier.DocumentAttempt> = [{ call: "c1", callerLeg: "A", leg: "B", status: 200 }]
  const bye = (id: string, leg: string, op: "send" | "expect", atUs?: number) =>
    step(id, leg, op, { method: "BYE", inDialog: true, ...(atUs === undefined ? {} : { atUs }) })
  const final = (id: string, leg: string, op: "send" | "expect", status: number, atUs?: number) =>
    step(id, leg, op, { status, cseqMethod: "BYE", inDialog: true, ...(atUs === undefined ? {} : { atUs }) })
  const crossed = [
    bye("s19", "B", "send", 1_000),
    bye("s21", "A", "expect", 2_000),
    bye("s22", "A", "send", 11_000),
    bye("s23", "B", "expect", 12_000),
    final("s24", "B", "send", 481, 13_000),
    final("s25", "A", "expect", 481, 14_000),
    final("s26", "A", "send", 501, 15_000),
    final("s27", "B", "expect", 501, 16_000)
  ]
  const relayed = (release: string, onRunAnswer: boolean, callLegs: ReadonlyArray<string> = ["A", "B"]) => ({ release, onRunAnswer, callLegs })

  it("names the system's answer to the crossing BYE and to the peer's BYE, and its BYE onto the peer's released leg", () => {
    expect([...teardownCrossAnswerSteps(read(crossed, callAB))].sort()).toEqual(["s25", "s27"])
    expect([...teardownCrossRelaySteps(read(crossed, callAB))]).toEqual([["s23", relayed("s19", true)]])
  })

  it("names the answer on the crossed leg where the party's BYE left first and the system's crossed it", () => {
    const partyFirst = [
      bye("s10", "A", "send", 1_000),
      bye("s11", "A", "expect", 2_000),
      final("s12", "A", "expect", 481, 3_000),
      final("s13", "A", "send", 200, 4_000)
    ]
    expect([...teardownCrossAnswerSteps(read(partyFirst))]).toEqual(["s12"])
    expect(teardownCrossRelaySteps(read(partyFirst)).size).toBe(0)
  })

  it("names nothing where the party answered the system's BYE before its own, and no peer where no attempt ties the legs", () => {
    const sequential = [
      bye("s19", "B", "send", 1_000),
      bye("s21", "A", "expect", 2_000),
      final("s22", "A", "send", 200, 3_000),
      final("s23", "B", "expect", 200, 4_000)
    ]
    expect(teardownCrossAnswerSteps(read(sequential, callAB)).size).toBe(0)
    expect(teardownCrossRelaySteps(read(sequential, callAB)).size).toBe(0)
    expect([...teardownCrossAnswerSteps(read(crossed))].sort()).toEqual(["s25", "s27"])
    expect(teardownCrossRelaySteps(read(crossed)).size).toBe(0)
  })

  it("names no BYE onto a peer's leg whose party released it after the system's BYE on the crossed leg", () => {
    const peerLater = [crossed[1]!, crossed[2]!, crossed[0]!, ...crossed.slice(3)]
    expect([...teardownCrossAnswerSteps(read(peerLater, callAB))].sort()).toEqual(["s25", "s27"])
    expect(teardownCrossRelaySteps(read(peerLater, callAB)).size).toBe(0)
  })

  it("names nothing where the party answered the system's BYE 200, then sent a BYE of its own on the dialog that ended", () => {
    const ended = [
      bye("s1", "B", "send", 1_000),
      bye("s2", "A", "expect", 2_000),
      final("s3", "A", "send", 200, 3_000),
      final("s4", "B", "expect", 200, 4_000),
      bye("s5", "A", "send", 5_000),
      final("s6", "A", "expect", 481, 6_000)
    ]
    expect(teardownCrossAnswerSteps(read(ended, callAB)).size).toBe(0)
    expect(teardownCrossRelaySteps(read(ended, callAB)).size).toBe(0)
  })

  describe("the bound of the BYE that left first: the second leaves inside its transaction (RFC 3261 §17.1.2.2)", () => {
    const unanswered = (gapUs: number | undefined) => [
      bye("s19", "B", "send", 0),
      bye("s21", "A", "expect", 1_000),
      final("s27", "B", "expect", 408, 2_000),
      bye("s40", "A", "send", gapUs === undefined ? undefined : 1_000 + gapUs),
      final("s41", "A", "expect", 481)
    ]
    const answeredLate = (gapUs: number | undefined) => [
      ...unanswered(gapUs),
      final("s42", "A", "send", 481, gapUs === undefined ? undefined : 2_000 + gapUs)
    ]

    it("names the crossing where the second BYE left inside the first one's 64·T1, the document stating no final to the first", () => {
      expect([...teardownCrossAnswerSteps(read(unanswered(31_999_999), callAB))].sort()).toEqual(["s27", "s41"])
    })

    it("names nothing where the second BYE left once that transaction was over, or the document states no instant", () => {
      expect(teardownCrossAnswerSteps(read(unanswered(32_000_000), callAB)).size).toBe(0)
      expect(teardownCrossAnswerSteps(read(unanswered(undefined), callAB)).size).toBe(0)
    })

    it("holds where the document states the first one's final after the second BYE: a late final crosses nothing past 64·T1", () => {
      expect([...teardownCrossAnswerSteps(read(answeredLate(31_999_999), callAB))].sort()).toEqual(["s27", "s41"])
      expect(teardownCrossAnswerSteps(read(answeredLate(39_000_000), callAB)).size).toBe(0)
      expect(teardownCrossAnswerSteps(read(answeredLate(undefined), callAB)).size).toBe(0)
    })
  })

  describe("a peer leg released before the crossing (RFC 3261 §15.1.1)", () => {
    const callABC: ReadonlyArray<Classifier.DocumentAttempt> = [
      { call: "c1", callerLeg: "A", leg: "B", status: 200 },
      { call: "c1", callerLeg: "A", leg: "C", status: 200 }
    ]
    const peerAnswered = (status: number | undefined) => [
      bye("s5", "B", "send", 1_000),
      ...(status === undefined ? [] : [final("s6", "B", "expect", status, 2_000)]),
      bye("s21", "A", "expect", 3_000),
      bye("s22", "A", "send", 4_000),
      bye("s23", "B", "expect", 5_000),
      final("s25", "A", "expect", 481, 6_000),
      final("s26", "A", "send", 501, 7_000)
    ]

    it("is released by a 2xx, a 481, a 408 or no final to its party's BYE: the system's BYE onto it named", () => {
      for (const status of [200, 481, 408, undefined]) {
        expect([status, [...teardownCrossRelaySteps(read(peerAnswered(status), callABC))]]).toEqual([
          status,
          [["s23", relayed("s5", false, ["A", "B", "C"])]]
        ])
      }
    })

    it("is not released by another final the document states: a 403 or a 501 leaves its dialog up, no BYE onto it named", () => {
      for (const status of [403, 486, 501]) {
        expect([status, teardownCrossRelaySteps(read(peerAnswered(status), callABC)).size]).toEqual([status, 0])
        expect([status, teardownCrossAnswerSteps(read(peerAnswered(status), callABC)).has("s6")]).toEqual([status, false])
      }
    })

    it("is released, on the run's own answer, where its party's BYE crossed the system's and the system answers it itself", () => {
      expect([...teardownCrossRelaySteps(read(crossed, callAB))]).toEqual([["s23", relayed("s19", true)]])
    })
  })

  describe("the system's BYE relaying the crossing BYE onto a released peer leg (RFC 3261 §15)", () => {
    it("names the first BYE onto the peer after the crossing party's BYE, never a later one owed to another of its dialogs", () => {
      const twice = [...crossed.slice(0, 4), bye("s30", "B", "expect", 12_500), ...crossed.slice(4)]
      expect([...teardownCrossRelaySteps(read(twice, callAB))]).toEqual([["s23", relayed("s19", true)]])
      const before = [crossed[0]!, crossed[1]!, bye("s20", "B", "expect", 1_500), ...crossed.slice(2)]
      expect([...teardownCrossRelaySteps(read(before, callAB))]).toEqual([["s23", relayed("s19", true)]])
    })

    it("names no BYE onto the peer that leaves once the system answered the crossing BYE", () => {
      const answeredFirst = [...crossed.slice(0, 3), crossed[5]!, crossed[3]!, crossed[4]!, ...crossed.slice(6)]
      expect(teardownCrossRelaySteps(read(answeredFirst, callAB)).size).toBe(0)
    })

    it("names one BYE onto a peer leg, the earliest, where two crossings each reach a BYE onto it", () => {
      const callABC: ReadonlyArray<Classifier.DocumentAttempt> = [
        { call: "c1", callerLeg: "A", leg: "B", status: 200 },
        { call: "c1", callerLeg: "A", leg: "C", status: 200 }
      ]
      const twoCrossings = [
        bye("s1", "A", "send", 1_000),
        bye("s2", "B", "expect", 2_000),
        bye("s3", "C", "expect", 2_000),
        bye("s4", "B", "send", 3_000),
        bye("s5", "A", "expect", 4_000),
        bye("s6", "C", "send", 5_000),
        bye("s7", "A", "expect", 6_000),
        final("s8", "B", "send", 481, 7_000),
        final("s9", "A", "expect", 481, 7_000),
        final("s10", "A", "send", 481, 8_000),
        final("s11", "B", "expect", 481, 8_000),
        final("s12", "C", "send", 481, 9_000),
        final("s13", "C", "expect", 200, 10_000)
      ]
      expect([...teardownCrossRelaySteps(read(twoCrossings, callABC))]).toEqual([["s5", relayed("s1", false, ["A", "B", "C"])]])
    })
  })
})
