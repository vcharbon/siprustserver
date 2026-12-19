/**
 * The main error of one cell, on its own: which of a cell's several sayings
 * the queue leads with, and how the two "died waiting" failures are spelled.
 *
 * The precedence is the whole claim: a charge the audit stands behind beats
 * the step the run died at, which beats any other failure, and a cell that
 * passed or never ran says nothing at all.
 */
import type * as Bundle from "../src/bundle/index.js"
import type * as Confrontation from "../src/confrontation.js"
import { describe, expect, it } from "vitest"
import { citation, failingBody, gatedOnText, MainErrorKind, mainErrorOf, sourceFaultOf } from "../src/main-error.js"

const finding = (
  rule: string,
  detail: string,
  offending?: number
): Bundle.RfcFinding => ({
  rule,
  lane: "127.0.0.1:5080",
  detail,
  advisory: false,
  gating: true,
  ...(offending === undefined ? {} : { offending })
})

const died: Bundle.Failure = {
  failure: "unmatched-datagram",
  step: "s14",
  leg: "A",
  gated_on: { kind: "response", status: 200, cseq_method: "INVITE" },
  reason: "gated on early dialog \"f5\", which must be a dialog of its own",
  arrived: { kind: "response", status: 200, reason: "OK", cseq_method: "INVITE", cseq: 1 }
}

const timedOut: Bundle.Failure = {
  failure: "expect-timed-out",
  step: "s9",
  leg: "B",
  gated_on: "BYE",
  within_ms: 32_000
}

const checkFailed: Bundle.Failure = {
  failure: "check-failed",
  site: "s3.postcondition",
  field: "cdr.count",
  op: "eq",
  expected: "1",
  observed: "0"
}

const verdict = (
  failures: ReadonlyArray<Bundle.Failure>,
  status: Bundle.VerdictStatus = "failed"
): Bundle.RunVerdict => ({
  case: "capture_x.pcap.gz-case1",
  lane: "fake",
  status,
  failures,
  ...(failures.length === 0 ? {} : { failed_step: "s14" })
})

const failed = { passed: false, skipped: null }

const bodyRow = (over: Partial<Confrontation.ConfrontationRecord> = {}): Confrontation.ConfrontationRecord => ({
  lane: "fake",
  capture: "capture_x.pcap.gz",
  case: "capture_x.pcap.gz-case1",
  run: 0,
  step: "s29",
  kind: "body",
  signature: "body:sdp:m0:a=ptime:initial-invite",
  name: "application/sdp",
  scope: "initial-invite",
  captured: ["a=ptime:20"],
  replayed: ["a=ptime:30"],
  inbound: false,
  added: [],
  removed: [],
  class: "unknown",
  rule: "",
  ticket: "",
  ...over
})

describe("mainErrorOf", () => {
  it("says nothing of a cell that passed, whatever else it carries", () => {
    expect(mainErrorOf({
      passed: true,
      skipped: null,
      verdict: verdict([died]),
      charged: [finding("rport-echo", "x — RFC 3581 §4 requires it")]
    })).toBeNull()
  })

  it("says nothing of a cell the lane skipped", () => {
    expect(mainErrorOf({ passed: false, skipped: "blocked:no-mrf", charged: [] })).toBeNull()
  })

  it("leads with the interpreter's refusal, whatever the audit or the verdict say", () => {
    expect(mainErrorOf({
      ...failed,
      error: "replay exited 2 (refused) and left no bundle:\nrefused: lint refuses this lane",
      verdict: verdict([died]),
      charged: [finding("rport-echo", "x — RFC 3581 §4")]
    })).toEqual({
      kind: "refused",
      rule: "interpreter-refused",
      rfc: null,
      step: null,
      expected: null,
      detail: "replay exited 2 (refused) and left no bundle:"
    })
  })

  it("leads with a charge over the step the run died at", () => {
    const error = mainErrorOf({
      ...failed,
      verdict: verdict([died]),
      charged: [finding(
        "unsupported-415-accepts",
        "Sent 415 response carries no Accept header — {Uas} RFC 3261 §8.2.3 / RFC3261-MUST-036",
        7
      )]
    })
    expect(error).toEqual({
      kind: "rfc",
      rule: "unsupported-415-accepts",
      rfc: "RFC 3261 §8.2.3",
      step: null,
      expected: null,
      detail: "Sent 415 response carries no Accept header — {Uas} RFC 3261 §8.2.3 / RFC3261-MUST-036"
    })
  })

  describe("a scripted party's source fault", () => {
    const fault: Bundle.RfcFinding = {
      ...finding("no-200-after-cancel", "Answered with a 200 after the CANCEL — RFC 3261 §9.2 has it answer 487", 12),
      gating: false,
      actor: "uas1",
      source_fault: true
    }
    const beside = {
      rule: "no-200-after-cancel",
      rfc: "RFC 3261 §9.2",
      detail: "uas1: Answered with a 200 after the CANCEL — RFC 3261 §9.2 has it answer 487"
    }

    it("is never a main error: it fails no cell, and a cell that passed says nothing", () => {
      expect(MainErrorKind.literals).not.toContain("source-fault")
      expect(mainErrorOf({ passed: true, skipped: null, verdict: verdict([]), charged: [], source: [fault] })).toBeNull()
      expect(sourceFaultOf([fault])).toEqual(beside)
    })

    it("never hides the step the run died at: the death leads, the source fault beside it", () => {
      expect(mainErrorOf({ ...failed, verdict: verdict([died]), charged: [], source: [fault] })).toEqual({
        kind: "died",
        rule: null,
        rfc: null,
        step: "s14",
        expected: "200 to INVITE",
        detail: "gated on early dialog \"f5\", which must be a dialog of its own",
        source: beside
      })
    })

    it("never hides a charge the SUT answers for, nor any other failure", () => {
      const charge = finding("cseq-in-dialog-order", "CSeq reused — RFC 3261 §12.2.1.1", 20)
      const charged = mainErrorOf({ ...failed, verdict: verdict([]), charged: [charge], source: [fault] })
      expect([charged?.kind, charged?.source]).toEqual(["rfc", beside])
      const other = mainErrorOf({ ...failed, verdict: verdict([checkFailed]), charged: [], source: [fault] })
      expect([other?.kind, other?.rule, other?.source]).toEqual(["failure", "check-failed", beside])
    })

    it("stands beside a body the gate refused", () => {
      const error = mainErrorOf({
        ...failed,
        verdict: verdict([]),
        charged: [],
        source: [fault],
        body: [bodyRow()],
        bodyGated: true
      })
      expect([error?.kind, error?.source]).toEqual(["bad-body", beside])
    })

  })

  describe("a failure a lane rule answered", () => {
    // The death at s14 is answered by the accepted shape record at its step;
    // the cell is red on the header record no rule of the lane accepts.
    const answeredDeath = bodyRow({
      kind: "shape",
      step: "s14",
      signature: "shape:status-substitution:481->487:response:487:INVITE",
      name: "",
      scope: "response:487:INVITE",
      captured: ["status-substitution:481->487"],
      replayed: [],
      class: "accepted",
      rule: "a-named-substitution"
    })
    const unlistedHeader = bodyRow({
      kind: "header",
      step: "s22",
      signature: "header:allow:response:200:OPTIONS",
      name: "Allow",
      scope: "response:200:OPTIONS",
      captured: ["INVITE, ACK"],
      replayed: ["INVITE, ACK, BYE"],
      class: "unlisted",
      rule: "an-unlisted-rule"
    })

    it("never leads where a record no rule accepts refused the cell: that record does", () => {
      expect(mainErrorOf({
        ...failed,
        verdict: verdict([died]),
        charged: [],
        records: [answeredDeath, unlistedHeader]
      })).toEqual({
        kind: "failure",
        rule: "header changed: allow on 200 to OPTIONS",
        rfc: null,
        step: "s22",
        expected: null,
        detail: "header changed: allow on 200 to OPTIONS (INVITE, ACK → INVITE, ACK, BYE)",
        headers: ["allow"]
      })
    })

    it("still leads where nothing else refused the cell, so the row names a failure", () => {
      expect(mainErrorOf({ ...failed, verdict: verdict([died]), charged: [], records: [answeredDeath] })?.kind)
        .toBe("died")
    })

    it("never leads with an omitted 100 the accepted shape record at its step answers", () => {
      const omitted: Bundle.Failure = {
        failure: "trying-omitted",
        step: "s13",
        leg: "B",
        arrived: { kind: "response", status: 487, reason: "Request Terminated", cseq_method: "INVITE", cseq: 2 },
        after_ms: 2
      }
      const answeredOmission = bodyRow({
        kind: "shape",
        step: "s13",
        signature: "shape:trying-omitted:response:100:INVITE",
        name: "",
        scope: "response:100:INVITE",
        captured: ["100"],
        replayed: ["487 after 2 ms"],
        class: "accepted",
        rule: "a-named-omission"
      })
      expect(mainErrorOf({
        ...failed,
        verdict: verdict([omitted]),
        charged: [],
        records: [answeredOmission, unlistedHeader]
      })?.step).toBe("s22")

      // Another passing shape record at that step states no omission, and answers none.
      const otherShape = { ...answeredOmission, signature: "shape:extra-message:487", scope: "", captured: ["extra-message:487"], replayed: [] }
      expect(mainErrorOf({
        ...failed,
        verdict: verdict([omitted]),
        charged: [],
        records: [otherShape, unlistedHeader]
      })?.rule).toBe("trying-omitted")
    })

    it("leaves an unanswered death leading over a refusing record", () => {
      const elsewhere = { ...answeredDeath, step: "s9" }
      expect(mainErrorOf({
        ...failed,
        verdict: verdict([died]),
        charged: [],
        records: [elsewhere, unlistedHeader]
      })?.kind).toBe("died")
    })
  })

  it("picks the charge on the earliest offending message, an unplaced one last", () => {
    const error = mainErrorOf({
      ...failed,
      charged: [
        finding("later", "later — RFC 3261 §12", 9),
        finding("unplaced", "no offending index"),
        finding("earlier", "earlier — RFC 3262 §3", 4)
      ]
    })
    expect(error?.rule).toEqual("earlier")
    expect(error?.rfc).toEqual("RFC 3262 §3")

    const onlyUnplaced = mainErrorOf({
      ...failed,
      charged: [finding("unplaced", "no citation at all")]
    })
    expect(onlyUnplaced?.rule).toEqual("unplaced")
    expect(onlyUnplaced?.rfc).toBeNull()
  })

  it("names the step the run died at and the message it was waiting for", () => {
    expect(mainErrorOf({ ...failed, verdict: verdict([died]), charged: [] })).toEqual({
      kind: "died",
      rule: null,
      rfc: null,
      step: "s14",
      expected: "200 to INVITE",
      detail: "gated on early dialog \"f5\", which must be a dialog of its own"
    })
  })

  it("reads an expect that timed out as a death on that step", () => {
    const error = mainErrorOf({ ...failed, verdict: verdict([timedOut]), charged: [] })
    expect(error?.kind).toEqual("died")
    expect(error?.step).toEqual("s9")
    expect(error?.expected).toEqual("BYE")
    expect(error?.detail).toContain("32000 ms")
  })

  it("prefers the death over an earlier failure of another kind", () => {
    const error = mainErrorOf({ ...failed, verdict: verdict([checkFailed, died]), charged: [] })
    expect(error?.kind).toEqual("died")
    expect(error?.step).toEqual("s14")
  })

  it("falls back to the first failure, under its own tag, where nothing died waiting", () => {
    const error = mainErrorOf({ ...failed, verdict: verdict([checkFailed]), charged: [] })
    expect(error?.kind).toEqual("failure")
    expect(error?.rule).toEqual("check-failed")
    expect(error?.step).toBeNull()
    expect(error?.expected).toBeNull()
    expect(error?.detail).not.toContain("\n")
    expect(error?.detail).toContain("cdr.count")
  })

  it("names the step of a failure that has one", () => {
    const sendFailed: Bundle.Failure = { failure: "send-failed", step: "s2", leg: "A", detail: "EPIPE" }
    const error = mainErrorOf({ ...failed, verdict: verdict([sendFailed]), charged: [] })
    expect(error?.rule).toEqual("send-failed")
    expect(error?.step).toEqual("s2")
    expect(error?.detail).toEqual("EPIPE")
  })

  it("says so when a failing cell has no verdict to read", () => {
    const error = mainErrorOf({ ...failed, charged: [] })
    expect(error?.kind).toEqual("failure")
    expect(error?.rule).toEqual("no-verdict")
  })

  it("names the confrontation records when the verdict is clean and the cell still did not pass", () => {
    const error = mainErrorOf({
      ...failed,
      verdict: verdict([], "ok"),
      charged: [],
      confrontation: { unknown: 2, unlisted: 1 }
    })
    expect(error?.kind).toEqual("failure")
    expect(error?.rule).toEqual("reclassified")
    expect(error?.detail).toEqual("confrontation: 2 unknown, 1 unlisted")
    // No classification to cite: the detail still says which tier answered.
    expect(mainErrorOf({ ...failed, verdict: verdict([], "ok"), charged: [] })?.detail)
      .toEqual("verdict ok with no failure named and no classification")
  })

  describe("a body row no rule accepts", () => {
    const clean = { ...failed, verdict: verdict([], "ok"), charged: [], confrontation: { unknown: 1, unlisted: 0 } }

    it("is bad-body at the row's step, the signature and the captured → replayed line its detail", () => {
      expect(mainErrorOf({ ...clean, body: [bodyRow(), bodyRow({ step: "s43" })] })).toEqual({
        kind: "bad-body",
        rule: "bad-body",
        rfc: null,
        step: "s29",
        expected: null,
        detail: "body:sdp:m0:a=ptime:initial-invite: a=ptime:20 → a=ptime:30"
      })
    })

    it("names the first line that differs of a whole-document row", () => {
      const text = bodyRow({
        signature: "body:text/plain:initial-invite",
        name: "text/plain",
        captured: ["first\r\nsecond\r\nthird\r\n"],
        replayed: ["first\r\nthird\r\nsecond\r\n"]
      })
      expect(mainErrorOf({ ...clean, body: [text] })?.detail)
        .toEqual("body:text/plain:initial-invite: second → third")
    })

    it("names a side that carries no line as (none), and an unattributed row has no step", () => {
      const dropped = bodyRow({ step: "", signature: "body:sdp:m0:a=fmtp:initial-invite", captured: ["a=fmtp:101 0-15"], replayed: [] })
      const error = mainErrorOf({ ...clean, body: [dropped] })
      expect(error?.step).toBeNull()
      expect(error?.detail).toEqual("body:sdp:m0:a=fmtp:initial-invite: a=fmtp:101 0-15 → (none)")
    })

    it("comes after the refusal, a charge, a death and the verdict's own failures", () => {
      const body = [bodyRow()]
      expect(mainErrorOf({ ...failed, error: "refused", verdict: verdict([]), charged: [], body })?.kind).toEqual("refused")
      expect(mainErrorOf({ ...failed, verdict: verdict([], "ok"), charged: [finding("r", "x — RFC 3261 §8")], body })?.kind)
        .toEqual("rfc")
      expect(mainErrorOf({ ...failed, verdict: verdict([died]), charged: [], body })?.kind).toEqual("died")
      expect(mainErrorOf({ ...failed, verdict: verdict([checkFailed]), charged: [], body })?.rule).toEqual("check-failed")
    })

    it("leads where the body gate is what refused a cell whose failures a named rule accepts", () => {
      const body = [bodyRow()]
      expect(mainErrorOf({ ...failed, verdict: verdict([died]), charged: [], body, bodyGated: true })?.kind)
        .toEqual("bad-body")
      expect(mainErrorOf({ ...failed, verdict: verdict([checkFailed]), charged: [], body, bodyGated: true })?.rule)
        .toEqual("bad-body")
      // Never over the interpreter's refusal or a charge that stands.
      expect(mainErrorOf({ ...failed, error: "refused", charged: [], body, bodyGated: true })?.kind).toEqual("refused")
      expect(
        mainErrorOf({ ...failed, verdict: verdict([died]), charged: [finding("r", "x — RFC 3261 §8")], body, bodyGated: true })
          ?.kind
      ).toEqual("rfc")
    })

    it("names what a whole-document row differs by where every line is the same", () => {
      const endings = bodyRow({
        signature: "body:text/plain:initial-invite",
        name: "text/plain",
        captured: ["first\r\nsecond\r\n"],
        replayed: ["first\nsecond\n"]
      })
      expect(mainErrorOf({ ...clean, body: [endings] })?.detail)
        .toEqual("body:text/plain:initial-invite: line endings differ (CRLF → LF)")
      const blank = bodyRow({
        signature: "body:text/plain:initial-invite",
        name: "text/plain",
        captured: ["first\r\nsecond\r\n"],
        replayed: ["first\r\n\r\nsecond\r\n"]
      })
      expect(mainErrorOf({ ...clean, body: [blank] })?.detail)
        .toEqual("body:text/plain:initial-invite: blank lines differ")
    })

    it("is bad-body for a body of any media type, the first differing line its detail", () => {
      const dataBody = bodyRow({
        step: "s33",
        signature: "body:application/vnd.example.data:request:BYE:in-dialog",
        name: "application/vnd.example.data",
        scope: "request:BYE:in-dialog",
        captured: ["dwdHAIIDjQEB"],
        replayed: [""]
      })
      expect(mainErrorOf({ ...clean, body: [dataBody] })).toEqual({
        kind: "bad-body",
        rule: "bad-body",
        rfc: null,
        step: "s33",
        expected: null,
        detail: "body:application/vnd.example.data:request:BYE:in-dialog: dwdHAIIDjQEB → (none)"
      })
    })

    it("leads with the earliest row a rule names, over an earlier unnamed one, the rule ahead of its signature", () => {
      const unnamed = bodyRow()
      const named = bodyRow({
        step: "s34",
        signature: "body:sdp:session:o=:request:ACK:in-dialog",
        scope: "request:ACK:in-dialog",
        captured: ["o=- 1 2 IN IP4 192.0.2.1"],
        replayed: ["o=- 9 9 IN IP4 192.0.2.2"],
        class: "unlisted",
        rule: "origin-rule"
      })
      expect(mainErrorOf({ ...clean, body: [unnamed, named] })).toEqual({
        kind: "bad-body",
        rule: "bad-body",
        rfc: null,
        step: "s34",
        expected: null,
        detail: "origin-rule: body:sdp:session:o=:request:ACK:in-dialog: o=- 1 2 IN IP4 192.0.2.1 → o=- 9 9 IN IP4 192.0.2.2"
      })
    })

    it("comes before reclassified: a clean verdict whose only reason is a body row reads bad-body", () => {
      expect(mainErrorOf({ ...clean, body: [bodyRow()] })?.rule).toEqual("bad-body")
      expect(mainErrorOf({ ...clean, body: [] })?.rule).toEqual("reclassified")
    })
  })

  describe("a header check that failed", () => {
    const headerCheck = (
      field: string,
      observed: string,
      over: Partial<Extract<Bundle.Failure, { failure: "check-failed" }>> = {}
    ): Bundle.Failure => ({
      failure: "check-failed",
      site: "step \"s7\"",
      field,
      op: "eq",
      expected: "a84f-1",
      observed,
      ...over
    })
    const headerRow = (name: string, step: string, scope: string): Confrontation.ConfrontationRecord =>
      bodyRow({
        kind: "header",
        step,
        signature: `header:${name.toLowerCase()}:${scope}`,
        name,
        scope,
        captured: ["a84f-1"],
        replayed: [],
        class: "unknown"
      })
    const finalRows = [headerRow("X-Session-Tag", "s7", "response:404:INVITE")]
    const lost = headerCheck("header(X-Session-Tag)", "absent")

    it("names the header, that it was lost, and the message it rode", () => {
      expect(mainErrorOf({ ...failed, verdict: verdict([lost]), charged: [], records: finalRows })).toEqual({
        kind: "failure",
        rule: "header lost: x-session-tag on 404 to INVITE",
        rfc: null,
        step: "s7",
        expected: null,
        detail: "header lost: x-session-tag on 404 to INVITE",
        headers: ["x-session-tag"]
      })
    })

    it("says changed for another value and added for a header the check wants absent", () => {
      const byeRows = [headerRow("Privacy", "s7", "request:BYE:in-dialog")]
      expect(
        mainErrorOf({ ...failed, verdict: verdict([headerCheck("header(Privacy)", "none")]), charged: [], records: byeRows })
          ?.rule
      ).toEqual("header changed: privacy on BYE")
      expect(
        mainErrorOf({
          ...failed,
          verdict: verdict([headerCheck("header(Privacy)", "id", { op: "absent", expected: "" })]),
          charged: [],
          records: byeRows
        })?.rule
      ).toEqual("header added: privacy on BYE")
      const inviteRows = [headerRow("Privacy", "s7", "initial-invite")]
      expect(
        mainErrorOf({
          ...failed,
          verdict: verdict([headerCheck("header(Privacy)", "absent", { op: "exists", expected: "" })]),
          charged: [],
          records: inviteRows
        })?.rule
      ).toEqual("header lost: privacy on INVITE")
    })

    it("lists every header check that failed, the first leading", () => {
      const changed = headerCheck("header(Subject)", "other", { site: "step \"s9\"" })
      const records = [...finalRows, headerRow("Subject", "s9", "response:200:INVITE")]
      expect(mainErrorOf({ ...failed, verdict: verdict([lost, changed]), charged: [], records })).toEqual({
        kind: "failure",
        rule: "header lost: x-session-tag on 404 to INVITE",
        rfc: null,
        step: "s7",
        expected: null,
        detail: "header lost: x-session-tag on 404 to INVITE; header changed: subject on 200 to INVITE (a84f-1 → other)",
        headers: ["x-session-tag", "subject"]
      })
    })

    it("lists a header lost the same way on the same message once, however many steps checked it", () => {
      const at = (step: string) => headerCheck("header(X-Session-Tag)", "absent", { site: `step "${step}"` })
      const records = [headerRow("X-Session-Tag", "s5", "response:180:INVITE"), headerRow("X-Session-Tag", "s7", "response:180:INVITE")]
      expect(mainErrorOf({ ...failed, verdict: verdict([at("s5"), at("s7")]), charged: [], records })).toEqual({
        kind: "failure",
        rule: "header lost: x-session-tag on 180 to INVITE",
        rfc: null,
        step: "s5",
        expected: null,
        detail: "header lost: x-session-tag on 180 to INVITE",
        headers: ["x-session-tag"]
      })
    })

    it("states a changed header's expected and observed values after its entry, the rule without them", () => {
      const changed = headerCheck("header(Subject)", "other", { expected: "first; second" })
      const error = mainErrorOf({ ...failed, verdict: verdict([changed, lost]), charged: [], records: [headerRow("Subject", "s7", "response:200:INVITE")] })
      expect(error?.rule).toEqual("header changed: subject on 200 to INVITE")
      expect(error?.detail).toEqual("header changed: subject on 200 to INVITE (first; second → other); header lost: x-session-tag on 200 to INVITE")
    })

    it("names an item of a header by its index, and the header alone where no record states the message", () => {
      expect(mainErrorOf({ ...failed, verdict: verdict([lost]), charged: [], records: [] })?.rule)
        .toEqual("header lost: x-session-tag")
      const item = headerCheck("header(Via)[1]", "absent")
      expect(
        mainErrorOf({ ...failed, verdict: verdict([item]), charged: [], records: [headerRow("Via", "s7", "response:180:INVITE")] })
          ?.rule
      ).toEqual("header lost: via[1] on 180 to INVITE")
    })

    it("groups an item of a header, and a header checked by its compact form, under the header's canonical name", () => {
      const item = headerCheck("header(Via)[1]", "absent")
      const compact = headerCheck("header(k)", "absent")
      const error = mainErrorOf({ ...failed, verdict: verdict([item, compact]), charged: [], records: [headerRow("Via", "s7", "response:180:INVITE")] })
      expect(error?.headers).toEqual(["via", "supported"])
    })

    it("keeps the generic tag for a check on no header, or whose header could not be read", () => {
      const ruri = headerCheck("ruri.user", "1555", { expected: "1556" })
      expect(mainErrorOf({ ...failed, verdict: verdict([ruri]), charged: [], records: finalRows })?.rule)
        .toEqual("check-failed")
      const unreadable = headerCheck("header(X-Session-Tag)", "unreadable: no message at this step")
      expect(mainErrorOf({ ...failed, verdict: verdict([unreadable]), charged: [], records: finalRows })?.rule)
        .toEqual("check-failed")
      const noPattern = headerCheck("header(X-Session-Tag)", "pattern does not compile: unclosed group", { op: "regex" })
      expect(mainErrorOf({ ...failed, verdict: verdict([noPattern]), charged: [], records: finalRows })?.rule)
        .toEqual("check-failed")
    })

    it("never leads over a death, a charge, or an earlier failure of another kind", () => {
      expect(mainErrorOf({ ...failed, verdict: verdict([lost, died]), charged: [], records: finalRows })?.kind)
        .toEqual("died")
      expect(
        mainErrorOf({ ...failed, verdict: verdict([lost]), charged: [finding("r", "x — RFC 3261 §8")], records: finalRows })
          ?.kind
      ).toEqual("rfc")
      expect(mainErrorOf({ ...failed, verdict: verdict([checkFailed, lost]), charged: [], records: finalRows })?.rule)
        .toEqual("check-failed")
    })
  })

  describe("a header row no rule accepts", () => {
    const clean = { ...failed, verdict: verdict([], "ok"), charged: [], confrontation: { unknown: 0, unlisted: 2 } }
    const row = (
      name: string,
      scope: string,
      sides: { readonly captured: ReadonlyArray<string>; readonly replayed: ReadonlyArray<string>; readonly inbound: boolean },
      step = "s9"
    ): Confrontation.ConfrontationRecord =>
      bodyRow({ kind: "header", step, signature: `header:${name}:${scope}`, name, scope, class: "unlisted", rule: "some-rule", ...sides })
    const lost = row("x-route-tag", "response:404:INVITE", { captured: ["a1"], replayed: [], inbound: true })
    const changed = row("subject", "request:BYE:in-dialog", { captured: ["a"], replayed: ["b"], inbound: true }, "s12")
    const onward = row("x-route-tag", "response:180:INVITE", { captured: [], replayed: ["a1"], inbound: true }, "s5")
    const moved = row("x-trace", "request:CANCEL", { captured: [], replayed: ["t"], inbound: false }, "s7")

    it("leads, where the header gate refused the cell, with its first row in the header form, every row listed once and its headers named", () => {
      expect(mainErrorOf({ ...clean, records: [lost, changed, onward, lost], headerGated: true })).toEqual({
        kind: "failure",
        rule: "header lost: x-route-tag on 404 to INVITE",
        rfc: null,
        step: "s9",
        expected: null,
        detail: "header lost: x-route-tag on 404 to INVITE; header changed: subject on BYE (a → b); " +
          "header relayed onward: x-route-tag on 180 to INVITE",
        headers: ["x-route-tag", "subject"]
      })
    })

    it("states a one-sided row the capture shows never reaching the system as moved", () => {
      expect(mainErrorOf({ ...clean, records: [moved], headerGated: true })?.rule).toEqual("header moved: x-trace on CANCEL")
    })

    it("comes after the body gate, and never over a refusal or a charge", () => {
      const body = [bodyRow()]
      expect(mainErrorOf({ ...clean, records: [lost], body, bodyGated: true, headerGated: true })?.kind).toEqual("bad-body")
      expect(mainErrorOf({ ...failed, error: "refused", charged: [], records: [lost], headerGated: true })?.kind)
        .toEqual("refused")
      expect(mainErrorOf({ ...clean, charged: [finding("r", "x — RFC 3261 §8")], records: [lost], headerGated: true })?.kind)
        .toEqual("rfc")
    })

    it("states the refusing record of a clean verdict in the header form too", () => {
      expect(mainErrorOf({ ...clean, records: [lost] })?.rule).toEqual("header lost: x-route-tag on 404 to INVITE")
    })

    it("names the header of a failed header check", () => {
      const check: Bundle.Failure = {
        failure: "check-failed",
        site: "step \"s9\"",
        field: "header(X-Route-Tag)",
        op: "eq",
        expected: "a1",
        observed: "absent"
      }
      expect(mainErrorOf({ ...failed, verdict: verdict([check]), charged: [], records: [lost] })?.headers)
        .toEqual(["x-route-tag"])
    })
  })

  it("survives a death the contract could not decode: no gate, no reason", () => {
    const bare = { failure: "unmatched-datagram", step: "s3", leg: "A" } as unknown as Bundle.Failure
    expect(mainErrorOf({ ...failed, verdict: verdict([bare]), charged: [] })).toEqual({
      kind: "died",
      rule: null,
      rfc: null,
      step: "s3",
      expected: null,
      detail: ""
    })
  })
})

describe("citation", () => {
  it("takes the first RFC the detail cites, section and all", () => {
    expect(citation("x — RFC 3581 §4 requires the server to set it; see RFC 3261 §18")).toEqual("RFC 3581 §4")
    expect(citation("dotted RFC 3261 §17.2.1 section")).toEqual("RFC 3261 §17.2.1")
    expect(citation("no section: RFC 3262 says so")).toEqual("RFC 3262")
    expect(citation("plain words")).toBeNull()
    // A sentence's full stop is not part of the section.
    expect(citation("required by RFC 3261 §4. The server then")).toEqual("RFC 3261 §4")
    expect(citation("RFC 3261 §17.2.1. Next")).toEqual("RFC 3261 §17.2.1")
  })
})

describe("gatedOnText", () => {
  it("spells the three gates as the run does", () => {
    expect(gatedOnText({ kind: "request", method: "BYE" })).toEqual("BYE")
    expect(gatedOnText({ kind: "response", status: 200, cseq_method: "INVITE" })).toEqual("200 to INVITE")
    expect(gatedOnText({ kind: "response", status: 200 })).toEqual("200")
  })

  it("keeps a timed-out expect's own string", () => {
    expect(gatedOnText("180 to INVITE")).toEqual("180 to INVITE")
  })
})

describe("failingBody", () => {
  it("keeps every body row no rule accepts, whatever its media type, in record order", () => {
    const sdp = bodyRow()
    const dataBody = bodyRow({ signature: "body:application/vnd.example.data:request:BYE:in-dialog" })
    const multipart = bodyRow({ signature: "body:multipart/mixed:initial-invite", class: "unlisted" })
    const accepted = bodyRow({ signature: "body:sdp:session:o=:initial-invite", class: "accepted" })
    const knownBug = bodyRow({ signature: "body:application/isup:initial-invite", class: "known-bug" })
    const header = bodyRow({ kind: "header", signature: "header:allow:initial-invite" })
    expect(failingBody([sdp, accepted, dataBody, header, knownBug, multipart])).toEqual([sdp, dataBody, multipart])
  })
})
