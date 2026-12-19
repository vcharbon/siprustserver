/**
 * A cell judged on a lane that classifies its differences (`deltas.ts`), read
 * back as the store holds it: each verdict failure whose probes at its place
 * the lane accepts is stated as their rule, with its ruling and the list, so a
 * cell whose every failure is stated passes with stated differences, a
 * datagram no step claimed by the probes of its own leg and CSeq, and a failure
 * the lane's table states stays the table's; a failure
 * a probe the lane does not accept answers, or no probe answers, a gating RFC
 * charge, and a bundle that does not read keep it failing; a probe at a step
 * with no failure changes no verdict and shows on an informative line; a lane
 * that classifies nothing judges the same bundle as before.
 */
import { NodeServices } from "@effect/platform-node"
import type { Classifier, Probe } from "@sip/pipeline"
import { LaneDifferences } from "@sip/rig"
import * as Results from "@sip/store/campaign-results"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { caseResultOf } from "../src/case-result.js"
import type { Cell, CellResult } from "../src/cell.js"
import { type Classified, type Deltas, DELTAS as DELTAS_LINE, deltaStatedOf } from "../src/deltas.js"
import { judge, type Typer } from "../src/judge.js"

const made: Array<string> = []

afterEach(() => {
  for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true })
})

const cell = (dir: string): Cell => ({
  id: "c",
  ref: "Flows/c",
  subcase: "s",
  retries: 0,
  tags: [],
  alone: false,
  heal: { healMs: 0, healRealClockOnSimulatedMs: 0 },
  checked: [],
  source: { file: "cases/c.ts", text: "" },
  locks: [],
  needs: [],
  dir,
  endpoints: ["alice", "bob"],
  called: ["bob"],
  planes: ["signalling"],
  egress: "bob"
})

const TYPER: Typer = ({ failures, rfc }) =>
  Effect.succeed([
    ...failures.map((failure, at): Results.Check => ({
      anchor: String(failure["site"] ?? failure["failure"]),
      field: String(failure["field"] ?? "*"),
      expected: null,
      seen: null,
      said: null,
      side: null,
      failure: at
    })),
    ...rfc.filter((finding) => finding.gating).map((finding): Results.Check => ({
      anchor: "rfc",
      field: finding.rule,
      expected: "no gating finding",
      seen: finding.detail,
      said: null,
      side: null
    }))
  ])

const delay = { ms: 0, from: "trigger", compressible: true, timer_linked: false }

/** Bob's BYE, then Alice's crossing the system's: the document's teardown, every step in a dialog. */
const PIVOT = {
  pivot_version: 3,
  case: { id: "c", title: "t", family: "f", variant: "repro", origin: "capture", lanes: {} },
  identities: [],
  calls: [],
  endpoints: [],
  actors: [],
  legs: [],
  flow: [
    { id: "s19", leg: "B", op: "send", in_dialog: true, msg: { method: "BYE" }, delay },
    { id: "s21", leg: "A", op: "expect", in_dialog: true, msg: { method: "BYE" }, delay },
    { id: "s22", leg: "A", op: "send", in_dialog: true, msg: { method: "BYE" }, delay },
    { id: "s23", leg: "B", op: "expect", in_dialog: true, msg: { method: "BYE" }, delay },
    { id: "s25", leg: "A", op: "expect", in_dialog: true, msg: { status: 481, "cseq-method": "BYE" }, delay }
  ],
  timing: { expect_budget_ms: 1000, settle_budget_ms: 1000 }
}

const turned200 = {
  failure: "unmatched-datagram",
  step: "s25",
  leg: "A",
  gated_on: { kind: "response", status: 481, cseq_method: "BYE" },
  reason: "status 200, expected 481",
  arrived: { kind: "response", status: 200, reason: "OK", cseq_method: "BYE", cseq: 2 }
}
const missingBye = { failure: "expect-timed-out", step: "s23", leg: "B", gated_on: "BYE", within_ms: 32000 }
const strayOptions = { failure: "unexpected-datagram", leg: "B", arrived: { kind: "request", method: "OPTIONS", cseq: 7 } }
const headerCheck = { failure: "check-failed", site: 'step "s21"', field: "header(X-Example)", op: "eq", expected: "a", observed: "absent" }

interface Bundle {
  readonly failures: ReadonlyArray<Readonly<Record<string, unknown>>>
  readonly rfc?: ReadonlyArray<{ readonly rule: string; readonly detail: string; readonly gating: boolean }>
  /** The document, or its text; the teardown where unstated. */
  readonly pivot?: unknown
}

const bundleOf = (b: Bundle): string => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "runner-deltas-"))
  made.push(dir)
  const write = (file: string, value: unknown) => fs.writeFileSync(path.join(dir, file), typeof value === "string" ? value : JSON.stringify(value))
  const failed = b.failures.length > 0
  write("verdict.json", { case: "c", lane: "hosted", status: failed ? "failed" : "ok", failures: b.failures })
  write("pivot.json", b.pivot ?? PIVOT)
  write("verifications.json", [
    { name: "call", source: "interpreter", answer: failed ? "fail" : "pass", ...(failed ? { detail: { failures: b.failures.map((_, at) => at) } } : {}) },
    { name: "cleanup", source: "lane gate", answer: "pass" }
  ])
  write("rfc.json", { status: "audited", findings: b.rfc ?? [] })
  fs.mkdirSync(path.join(dir, "recording"))
  return dir
}

const RULE = "teardown-cross"
const WHY = "the system answers each BYE itself"

/** A lane accepting `RULE`, which names the probes at s23 and s25, and naming the stray OPTIONS by an unlisted rule. */
const DELTAS: Deltas = {
  classifierFor: (_context: Classifier.CaseContext) => (probe: Probe.Probe): Classifier.Classification =>
    probe.step === "s23" || probe.step === "s25"
      ? { class: "accepted", rule: RULE, ticket: "" }
      : probe.kind === "shape" && probe.stray !== undefined
      ? { class: "unlisted", rule: "keepalive-stray", ticket: "" }
      : { class: "unknown", rule: "", ticket: "" },
  whyOf: (id) => (id === RULE ? WHY : ""),
  list: { file: "/pack/deltas/lab.json", pack: true }
}

/** The lane list as a line names it. */
const LIST = "/pack/deltas/lab.json (the pack's)"

/** The teardown, a declared hold of an ACK at s3 whose 2xx the system re-passed no time: a retransmission probe at a step with no failure. */
const HELD = { ...PIVOT, deviations: [{ id: "d1", kind: "delayed-automatic", step: "s3", retransmits: 2 }] }

/** The informative line of `result`'s probes its lane's list does not accept, where it shows one. */
const deltasLineOf = (result: CellResult) => (caseResultOf([], result).verifications ?? []).find((line) => line.name === DELTAS_LINE)

const LANE: LaneDifferences.Differences = {
  judged: new Set(["from", "to", "call-id", "cseq"]),
  unjudged: "a header the system does not process",
  classes: [],
  named: [],
  leavesOut: []
}

/** `b` judged on a lane stating `differences` and classifying by `deltas`, `null` classifying nothing. */
const judged = (b: Bundle, deltas: Deltas | null = DELTAS, differences: LaneDifferences.Differences = LaneDifferences.NONE): Promise<CellResult> => {
  const dir = bundleOf(b)
  return Effect.runPromise(
    judge(TYPER, "hosted", cell(dir), b.failures.length > 0 ? 1 : 0, "the tool said so", dir, differences, deltas ?? undefined).pipe(
      Effect.provide(NodeServices.layer)
    )
  )
}

const storedStatusOf = (result: CellResult): string => {
  const stored = caseResultOf([], result)
  return Results.statusOf({ skipped: stored.skipped, errorKind: stored.mainError?.kind ?? null, verifications: stored.verifications ?? [] })
}

const statedOf = (result: CellResult) =>
  (caseResultOf([], result).verifications ?? []).filter((line) => line.stated === true).map((line) => [line.message, line.detail?.["reason"]])

describe("a cell judged on a lane that classifies its differences", () => {
  it("passes with stated differences where a rule the lane accepts names every failure, each shown with its rule and ruling", async () => {
    const result = await judged({ failures: [turned200, missingBye] })
    expect([result.status, storedStatusOf(result)]).toEqual(["pass", "pass, with stated differences"])
    expect(statedOf(result)).toEqual([
      [`unmatched-datagram * (stated: ${RULE})`, WHY],
      [`expect-timed-out * (stated: ${RULE})`, WHY]
    ])
    expect(result.message).toBe(`2 stated difference(s): ${RULE} 2: ${WHY}; by the lane list ${LIST}`)
    const counted = (caseResultOf([], result).verifications ?? []).find((line) => line.name === "differences")
    expect(counted?.detail).toEqual({ differences: 2, headers: 0, list: "/pack/deltas/lab.json", pack: true })
  })

  it("states a lane's header class and a rule together, the header counted alone, the list named", async () => {
    const result = await judged({ failures: [headerCheck, turned200] }, DELTAS, LANE)
    expect([result.status, storedStatusOf(result)]).toEqual(["pass", "pass, with stated differences"])
    expect(result.checks.map((check) => check.stated?.difference)).toEqual(["unjudged-header", RULE])
    expect(result.message).toBe(
      `2 stated difference(s) on 1 header(s): unjudged-header 1 on 1 header(s): a header the system does not process; ${RULE} 1: ${WHY}` +
        `; by the lane list ${LIST}`
    )
  })

  it("names no list where the table states every failure, no rule stating one", async () => {
    const result = await judged({ failures: [headerCheck] }, DELTAS, LANE)
    expect([result.status, result.message]).toEqual(["pass", "1 stated difference(s) on 1 header(s): unjudged-header 1 on 1 header(s): a header the system does not process"])
  })

  it("fails on a failure whose probe the lane does not accept, the probe on an informative line, the accepted failure shown apart", async () => {
    const result = await judged({ failures: [turned200, strayOptions] })
    expect([result.status, storedStatusOf(result)]).toEqual(["failure", "fail"])
    expect(result.message).toBe("unexpected-datagram: leg=B arrived={\"kind\":\"request\",\"method\":\"OPTIONS\",\"cseq\":7}")
    expect(statedOf(result)).toEqual([[`unmatched-datagram * (stated: ${RULE})`, WHY]])
    expect(deltasLineOf(result)).toMatchObject({
      answer: "pass",
      informative: true,
      message: `1 probe(s) the lane list ${LIST} does not accept, deciding nothing: shape:extra-message:OPTIONS: unlisted (keepalive-stray)`
    })
  })

  it("states no failure at a step where one probe is accepted and another is not", async () => {
    const answerMissing = { failure: "expect-timed-out", step: "s25", leg: "A", gated_on: "481 to BYE", within_ms: 32000 }
    const byShape: Deltas = {
      ...DELTAS,
      classifierFor: () => (probe) =>
        probe.kind === "shape" && probe.shapeKind.shape === "status-substitution"
          ? { class: "accepted", rule: RULE, ticket: "" }
          : { class: "unlisted", rule: "another-row", ticket: "" }
    }
    const result = await judged({ failures: [turned200, answerMissing] }, byShape)
    expect([result.status, storedStatusOf(result), statedOf(result)]).toEqual(["failure", "fail", []])
  })

  it("states a datagram no step claimed by the probes of its own leg and CSeq alone", async () => {
    const strayAt = (cseq: number) => ({ failure: "unexpected-datagram", leg: "B", arrived: { kind: "request", method: "OPTIONS", cseq } })
    const byCseq: Deltas = {
      ...DELTAS,
      classifierFor: () => (probe) =>
        probe.kind === "shape" && probe.stray?.cseq === 7
          ? { class: "accepted", rule: RULE, ticket: "" }
          : { class: "unlisted", rule: "another-row", ticket: "" }
    }
    const result = await judged({ failures: [strayAt(7), strayAt(8)] }, byCseq)
    expect([result.status, statedOf(result)]).toEqual(["failure", [[`unexpected-datagram * (stated: ${RULE})`, WHY]]])
  })

  it("fails on a failure no probe answers, and on a header check the lane judges", async () => {
    const result = await judged({ failures: [turned200, headerCheck] })
    expect([result.status, storedStatusOf(result)]).toEqual(["failure", "fail"])
    expect(result.message).toBe('step "s21": header(X-Example) eq "a", observed "absent"')
  })

  it("keeps each verdict where an unaccepted probe stands at a step with no failure, the probe on an informative line", async () => {
    const cases: ReadonlyArray<readonly [Bundle, LaneDifferences.Differences, string]> = [
      [{ failures: [turned200, missingBye], pivot: HELD }, LaneDifferences.NONE, "pass, with stated differences"],
      [{ failures: [headerCheck], pivot: HELD }, LANE, "pass, with stated differences"],
      [{ failures: [], pivot: HELD }, LaneDifferences.NONE, "pass"],
      [{ failures: [turned200, headerCheck], pivot: HELD }, LaneDifferences.NONE, "fail"]
    ]
    for (const [bundle, differences, status] of cases) {
      const result = await judged(bundle, DELTAS, differences)
      expect([status, storedStatusOf(result)]).toEqual([status, status])
      expect([status, deltasLineOf(result)?.message]).toEqual([
        status,
        `1 probe(s) the lane list ${LIST} does not accept, deciding nothing: shape:retransmission:INVITE:2xx: unknown`
      ])
    }
  })

  it("fails on a gating RFC charge, every failure stated", async () => {
    const rfc = [{ rule: "sdp-origin-continuity", detail: "the origin changed", gating: true }]
    const result = await judged({ failures: [turned200, missingBye], rfc })
    expect([result.status, storedStatusOf(result)]).toEqual(["failure", "fail"])
    expect(result.message).toBe("rfc sdp-origin-continuity: the origin changed")
  })

  it("states nothing where the bundle's document does not read", async () => {
    const result = await judged({ failures: [turned200], pivot: "{ not a document" })
    expect([result.status, statedOf(result)]).toEqual(["failure", []])
  })

  it("leaves a failure the lane's table states to the table, an accepted probe at its step notwithstanding", () => {
    const accepted = (step: string): Classified => ({
      probe: { kind: "shape", step, shapeKind: { shape: "missing-message", method: "BYE" }, scope: undefined },
      classification: { class: "accepted", rule: RULE, ticket: "" }
    })
    const stated = deltaStatedOf(DELTAS, [missingBye, { ...missingBye, step: "s25" }], [accepted("s23"), accepted("s25")], new Set([0]))
    expect([...stated]).toEqual([[1, { difference: RULE, reason: WHY }]])
  })

  it("judges the same bundle as before on a lane that classifies nothing", async () => {
    const result = await judged({ failures: [turned200, missingBye] }, null)
    expect([result.status, storedStatusOf(result), statedOf(result)]).toEqual(["failure", "fail", []])
    expect(result.message).toBe(
      'unmatched-datagram: step=s25 leg=A gated_on={"kind":"response","status":481,"cseq_method":"BYE"} reason=status 200, expected 481 ' +
        'arrived={"kind":"response","status":200,"reason":"OK","cseq_method":"BYE","cseq":2}\n' +
        "expect-timed-out: step=s23 leg=B gated_on=BYE within_ms=32000"
    )
  })
})
