/**
 * The post-run escape hatch: a structural failure whose every divergence is a
 * rule-classified status substitution restates as passed ("ok with accepted
 * delta") — and NOTHING else is touched.
 */
import { NodeFileSystem } from "@effect/platform-node"
import { Bundle, Confrontation } from "@sip/contracts"
import { Reclassifier } from "@sip/pipeline"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { describe, expect, it } from "vitest"
import * as BlessAudit from "../src/audit.js"
import { reclassifierLayer } from "../src/reclassify.js"

const record = (over: Partial<Confrontation.ConfrontationRecord>): Confrontation.ConfrontationRecord => ({
  lane: "lab",
  capture: "cap.pcap.gz",
  case: "cap-case1",
  run: 0,
  step: "s7",
  kind: "shape",
  signature: "shape:status-substitution:503->500:initial-invite",
  name: "",
  scope: "initial-invite",
  captured: ["status-substitution:503->500"],
  replayed: [],
  inbound: false,
  added: [],
  removed: [],
  class: "accepted",
  rule: "final-class-kept",
  ticket: "",
  ...over
})

const cellDir = (records: ReadonlyArray<Confrontation.ConfrontationRecord>): string => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "reclassify-"))
  fs.writeFileSync(
    path.join(dir, "confrontation.ndjson"),
    records.map((r) => `${Confrontation.emitConfrontationRecord(r)}\n`).join("")
  )
  return dir
}

const unmatched = {
  failure: "unmatched-datagram" as const,
  step: "s7",
  leg: "A",
  gated_on: { kind: "response" as const, status: 503 },
  reason: "gated on response 503; 500 arrived",
  arrived: {
    kind: "response" as const,
    status: 500,
    reason: "Internal Server Error",
    cseq_method: "INVITE",
    cseq: 1
  }
}

const outcome = (over: Partial<Reclassifier.RunOutcome>): Reclassifier.RunOutcome => ({
  caseId: "cap-case1",
  lane: "lab",
  verdict: { case: "cap-case1", lane: "lab", status: "failed", failures: [unmatched] },
  dir: "/nowhere",
  passed: false,
  ...over
})

/** The deployment's reclassifier over the named audit sink and the real file system, asked about one cell. */
const reclassifyInto = (
  sink: Layer.Layer<BlessAudit.Sink>,
  o: Reclassifier.RunOutcome
): Promise<Reclassifier.Reclassified> =>
  Effect.runPromise(
    Effect.gen(function* () {
      const service = yield* Reclassifier.Service
      return yield* service.reclassify(o)
    }).pipe(
      Effect.provide(Layer.provide(reclassifierLayer, sink)),
      Effect.provide(NodeFileSystem.layer)
    )
  )

const reclassify = (o: Reclassifier.RunOutcome): Promise<Reclassifier.Reclassified> =>
  reclassifyInto(BlessAudit.Sink.silent, o)



const OFFENDING = `v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nm=image 0 udptl\r\n`

const charge = (over: Partial<Bundle.RfcFinding> = {}): Bundle.RfcFinding => ({
  rule: "answer-stream-matches-offer",
  lane: "203.0.113.1:5080",
  detail: `m=[0] offered "audio 4000 RTP/AVP", answered "image 0 udptl" (callId b-1@203.0.113.1, CSeq 1)`,
  advisory: false,
  gating: true,
  offending_message: { leg: "A", seq: 2 },
  charged: "203.0.113.1:5080",
  ...over
})


const message = (seq: number, dir: Bundle.Dir, callId: string, body: string): Bundle.RecordedMessage => ({
  seq,
  dir,
  at_us: 0,
  raw: `SIP/2.0 200 OK\r\nCall-ID: ${callId}\r\nCSeq: 1 INVITE\r\nContent-Length: ${body.length}\r\n\r\n${body}`
})

/** A cell dir carrying its confrontation, its audit and its per-leg recording. */
const audited = (
  records: ReadonlyArray<Confrontation.ConfrontationRecord>,
  findings: ReadonlyArray<Bundle.RfcFinding>,
  messages: ReadonlyArray<Bundle.RecordedMessage>
): string => {
  const dir = cellDir(records)
  fs.writeFileSync(
    path.join(dir, "rfc.json"),
    Bundle.emitRunRfcAudit({ status: "audited", findings })
  )
  fs.mkdirSync(path.join(dir, "recording"))
  fs.writeFileSync(
    path.join(dir, "recording", "A.jsonl"),
    messages.map((m) => `${Bundle.emitRecordedMessage(m)}\n`).join("")
  )
  return dir
}

/** The INVITE the SUT's 200 answers, sent to it on its own call. */
const asked: Bundle.RecordedMessage = {
  seq: 3,
  dir: "out",
  at_us: 0,
  raw: `INVITE sip:b@203.0.113.1 SIP/2.0\r\nCall-ID: b-1@203.0.113.1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n`
}

const relayed = [
  message(1, "out", "A-9@pivot.invalid", OFFENDING),
  message(2, "in", "b-1@203.0.113.1", OFFENDING),
  asked
]


describe("the reclassifier", () => {
  it("restates a run failed only on rule-accepted substitutions, with the rules named", async () => {
    const dir = cellDir([record({})])
    const got = await reclassify(outcome({ dir }))
    expect(got.passed).toBe(true)
    expect(got.reason).toContain("final-class-kept")
  })

  it("an unclassified record leaves the failure standing", async () => {
    const dir = cellDir([record({ class: "unknown", rule: "" })])
    expect((await reclassify(outcome({ dir }))).passed).toBe(false)
  })

  describe("a body row no rule accepts fails its cell", () => {
    const bodyRow = record({
      kind: "body",
      name: "application/sdp",
      signature: "body:sdp:m0:a=rtpmap:response:200:INVITE",
      scope: "response:200:INVITE",
      captured: ["a=rtpmap:8 PCMA/8000"],
      replayed: ["a=rtpmap:0 PCMU/8000"],
      class: "unknown",
      rule: ""
    })
    const ok = { case: "cap-case1", lane: "lab", status: "ok" as const }

    it("a cell the interpreter passed is failed by it, the row named, the counts kept", async () => {
      const dir = cellDir([bodyRow])
      const got = await reclassify(outcome({ dir, passed: true, verdict: ok }))
      expect(got.passed).toBe(false)
      expect(got.reason).toContain("bad-body")
      expect(got.reason).toContain("body:sdp:m0:a=rtpmap:response:200:INVITE")
      expect(got.hits).toContainEqual({ family: "delta", rule: "(unnamed)", bucket: "unknown", hits: 1 })
    })

  })

  describe("a header row no rule accepts fails its cell", () => {
    const ok = { case: "cap-case1", lane: "lab", status: "ok" as const }
    const headerRow = record({
      kind: "header",
      step: "s9",
      name: "X-Route-Tag",
      signature: "header:x-route-tag:response:404:INVITE",
      scope: "response:404:INVITE",
      captured: ["a1"],
      replayed: [],
      inbound: true,
      class: "unlisted",
      rule: "some-rule"
    })
    const gate = { family: "bless", rule: "bad-header", bucket: "fired", hits: 1 }

    it("a cell the interpreter passed is failed by it, the row named and the gate counted", async () => {
      const got = await reclassify(outcome({ dir: cellDir([headerRow]), passed: true, verdict: ok }))
      expect(got.passed).toBe(false)
      expect(got.reason).toContain("bad-header")
      expect(got.reason).toContain("header:x-route-tag:response:404:INVITE")
      expect(got.hits).toContainEqual(gate)
    })
  })

  it("never forgives a post-run cleanup breach, whatever the sheet says", async () => {
    const dir = cellDir([record({})])
    const got = await reclassify(
      outcome({
        dir,
        verdict: {
          case: "cap-case1",
          lane: "lab",
          status: "failed",
          failures: [
            {
              failure: "check-failed",
              site: "post-run cleanup",
              field: "sut.reaped",
              op: "reaped",
              expected: "every call removed, no lock, stamp, mark or dropped INVITE final left",
              observed: "call leak: creations (2) != removals (1)"
            }
          ]
        }
      })
    )
    expect(got.passed).toBe(false)
  })

  it("a missing record file leaves the failure standing", async () => {
    expect((await reclassify(outcome({}))).passed).toBe(false)
  })
})

/**
 * The post-run RFC ruling wired into the same escape hatch: a
 * gating charge the run reads back to a peer stops failing the cell, and one
 * that stands fails it whatever the verdict side says.
 */
describe("the RFC gate's charges, read back to their author", () => {
  const header = record({ kind: "header", signature: "header:Allow", rule: "", class: "accepted" })
  const settled = { case: "cap-case1", lane: "lab", status: "ok" as const }

  it("leaves a cell red on a charge no peer committed", async () => {
    const dir = audited([header], [charge()], relayed)
    expect((await reclassify(outcome({ dir, verdict: settled }))).passed).toBe(false)
  })

  it("refuses to green a cell over a standing charge, though every failure is classified", async () => {
    const dir = audited([record({})], [charge()], relayed)
    expect((await reclassify(outcome({ dir }))).passed).toBe(false)
  })
})
