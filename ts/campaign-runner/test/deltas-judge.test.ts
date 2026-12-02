/**
 * A cell judged on a lane that classifies its differences (`deltas.ts`), read
 * back as the store holds it: each verdict failure a probe the lane accepts
 * answers is stated as that rule, with its ruling, so a cell whose every
 * failure is stated passes with stated differences; a probe the lane does not
 * accept, a failure no probe answers, a gating RFC charge, and a bundle that
 * does not read keep it failing; a lane that classifies nothing judges the
 * same bundle as before.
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
import type { Deltas } from "../src/deltas.js"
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
  /** The document's text; the teardown where unstated. */
  readonly pivot?: string
}

const bundleOf = (b: Bundle): string => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "runner-deltas-"))
  made.push(dir)
  const write = (file: string, value: unknown) => fs.writeFileSync(path.join(dir, file), typeof value === "string" ? value : JSON.stringify(value))
  write("verdict.json", { case: "c", lane: "hosted", status: "failed", failures: b.failures })
  write("pivot.json", b.pivot ?? PIVOT)
  write("verifications.json", [
    { name: "call", source: "interpreter", answer: "fail", detail: { failures: b.failures.map((_, at) => at) } },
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
  whyOf: (id) => (id === RULE ? WHY : "")
}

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
    judge(TYPER, "hosted", cell(dir), 1, "the tool said so", dir, differences, deltas ?? undefined).pipe(Effect.provide(NodeServices.layer))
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
    expect(result.message).toBe(`2 stated difference(s): ${RULE} 2: ${WHY}`)
  })

  it("states a lane's header class and a rule together, the header counted alone", async () => {
    const result = await judged({ failures: [headerCheck, turned200] }, DELTAS, LANE)
    expect([result.status, storedStatusOf(result)]).toEqual(["pass", "pass, with stated differences"])
    expect(result.checks.map((check) => check.stated?.difference)).toEqual(["unjudged-header", RULE])
    expect(result.message).toBe(
      `2 stated difference(s) on 1 header(s): unjudged-header 1 on 1 header(s): a header the system does not process; ${RULE} 1: ${WHY}`
    )
  })

  it("fails on a probe the lane does not accept, naming its rule, the accepted failures shown apart", async () => {
    const result = await judged({ failures: [turned200, strayOptions] })
    expect([result.status, storedStatusOf(result)]).toEqual(["failure", "fail"])
    expect(result.message).toBe(
      "unexpected-datagram: leg=B arrived={\"kind\":\"request\",\"method\":\"OPTIONS\",\"cseq\":7}\n" +
        "delta shape:extra-message:OPTIONS: unlisted (keepalive-stray)"
    )
    expect(statedOf(result)).toEqual([[`unmatched-datagram * (stated: ${RULE})`, WHY]])
  })

  it("fails on a failure no probe answers, and on a header check the lane judges", async () => {
    const result = await judged({ failures: [turned200, headerCheck] })
    expect([result.status, storedStatusOf(result)]).toEqual(["failure", "fail"])
    expect(result.message).toBe('step "s21": header(X-Example) eq "a", observed "absent"')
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
