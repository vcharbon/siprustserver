/**
 * A cell judged under its lane's stated differences, read back as the store
 * holds it: a cell whose every verdict failure is stated passes with stated
 * differences, its stated lines shown and counted; a stated difference beside
 * an unstated header failure, a failure of another kind, a failing gate
 * charged with nothing or a gating RFC finding still fails, its stated lines
 * shown apart; a lane stating nothing judges the same bundle as before.
 */
import { NodeServices } from "@effect/platform-node"
import { LaneDifferences } from "@sip/rig"
import * as Results from "@sip/store/campaign-results"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { caseResultOf, storedOutcomeOf } from "../src/case-result.js"
import type { Cell, CellResult } from "../src/cell.js"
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

const LANE: LaneDifferences.Differences = {
  judged: new Set(["from", "to", "supported"]),
  unjudged: "a header the system does not process",
  classes: [],
  named: [{ name: "own-option-tag", header: "supported", adds: ["replaces"], reason: "the system adds its own option tag" }],
  leavesOut: []
}

/** A verdict failure as a check, at its site, its index kept: the base's typer's reading. */
const TYPER: Typer = ({ failures, rfc }) =>
  Effect.succeed([
    ...failures.map((failure, at): Results.Check => ({
      anchor: String(failure["site"] ?? failure["failure"]),
      field: String(failure["field"] ?? "*"),
      expected: typeof failure["expected"] === "string" ? failure["expected"] : null,
      seen: typeof failure["observed"] === "string" ? failure["observed"] : null,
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

const header = (name: string, expected: string, observed: string) => ({
  failure: "check-failed",
  site: 'step "s3"',
  field: `header(${name})`,
  op: "eq",
  expected,
  observed
})

interface Bundle {
  readonly failures: ReadonlyArray<Readonly<Record<string, unknown>>>
  /** The lane's lines; the call charged with every failure, the cleanup passing, where none is stated. */
  readonly lines?: ReadonlyArray<unknown> | null
  /** The audit's findings, none where unstated; `null` writes no `rfc.json`, a string writes that text as it. */
  readonly rfc?: ReadonlyArray<{ readonly rule: string; readonly detail: string; readonly gating: boolean }> | null | string
}

const bundleOf = (b: Bundle): string => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "runner-stated-"))
  made.push(dir)
  const write = (file: string, value: unknown) => fs.writeFileSync(path.join(dir, file), JSON.stringify(value))
  write("verdict.json", { case: "c", lane: "hosted", status: b.failures.length === 0 ? "ok" : "failed", failures: b.failures })
  const lines = b.lines === undefined
    ? [
      b.failures.length === 0
        ? { name: "call", source: "interpreter", answer: "pass" }
        : { name: "call", source: "interpreter", answer: "fail", detail: { failures: b.failures.map((_, at) => at) } },
      { name: "cleanup", source: "lane gate", answer: "pass" }
    ]
    : b.lines
  if (lines !== null) write("verifications.json", lines)
  if (typeof b.rfc === "string") fs.writeFileSync(path.join(dir, "rfc.json"), b.rfc)
  else if (b.rfc !== null) write("rfc.json", { status: "audited", findings: b.rfc ?? [] })
  return dir
}

const judged = (b: Bundle, differences?: LaneDifferences.Differences): Promise<CellResult> => {
  const dir = bundleOf(b)
  const gating = Array.isArray(b.rfc) && b.rfc.some((f) => f.gating)
  const exit = b.failures.length > 0 || gating || b.rfc === null || typeof b.rfc === "string" ? 1 : 0
  return Effect.runPromise(
    judge(TYPER, "hosted", cell(dir), exit, "the tool said so", dir, differences).pipe(Effect.provide(NodeServices.layer))
  )
}

/** The status the store reads back off the result's lines. */
const storedStatusOf = (result: CellResult): string => {
  const stored = caseResultOf([], result)
  return Results.statusOf({ skipped: stored.skipped, errorKind: stored.mainError?.kind ?? null, verifications: stored.verifications ?? [] })
}

const statedLinesOf = (result: CellResult) => (caseResultOf([], result).verifications ?? []).filter((line) => line.stated === true)

describe("a cell judged under its lane's stated differences", () => {
  it("passes with stated differences where every failure is stated, each shown and the line counting them", async () => {
    const result = await judged({ failures: [header("X-Example", "a", "absent"), header("Supported", "100rel", "100rel, replaces")] }, LANE)
    expect(result.status).toBe("pass")
    expect(result.checks.map((check) => check.stated?.difference)).toEqual(["unjudged-header", "own-option-tag"])
    expect(storedStatusOf(result)).toBe("pass, with stated differences")
    expect(storedOutcomeOf([], result)).toBe("pass")
    expect(statedLinesOf(result).map((line) => [line.name, line.message])).toEqual([
      ["call", 'step "s3" header(X-Example) (stated: unjudged-header)'],
      ["call", 'step "s3" header(Supported) (stated: own-option-tag)']
    ])
    const counted = (caseResultOf([], result).verifications ?? []).find((line) => line.name === "differences")
    expect(counted).toMatchObject({ answer: "pass", informative: true, detail: { differences: 2, headers: 2 } })
    expect(counted?.message).toBe(
      "2 stated difference(s) on 2 header(s): unjudged-header 1 on 1 header(s): a header the system does not process; " +
        "own-option-tag 1 on 1 header(s): the system adds its own option tag"
    )
    expect(result.message).toBe(counted?.message)
  })

  it("fails on an unstated header failure beside a stated one, the stated one shown apart", async () => {
    const result = await judged({ failures: [header("X-Example", "a", "absent"), header("From", "a", "b")] }, LANE)
    expect(result.status).toBe("failure")
    expect(result.message).toBe('step "s3": header(From) eq "a", observed "b"')
    expect(storedStatusOf(result)).toBe("fail")
    expect(statedLinesOf(result).map((line) => line.message)).toEqual(['step "s3" header(X-Example) (stated: unjudged-header)'])
    expect(caseResultOf([], result).mainError?.rule).toBe('step "s3" header(From)')
  })

  it("fails on a failure of another kind beside a stated one", async () => {
    const result = await judged({ failures: [header("X-Example", "a", "absent"), { failure: "unmatched-datagram", leg: "a1" }] }, LANE)
    expect([result.status, storedStatusOf(result)]).toEqual(["failure", "fail"])
  })

  it("fails on a failing gate charged with nothing beside a stated failure", async () => {
    const failures = [header("X-Example", "a", "absent")]
    const lines = [
      { name: "call", source: "interpreter", answer: "fail", detail: { failures: [0] } },
      { name: "cleanup", source: "lane gate", answer: "fail", message: "1 call left" }
    ]
    const result = await judged({ failures, lines }, LANE)
    expect([result.status, storedStatusOf(result)]).toEqual(["failure", "fail"])
  })

  it("fails on a gating RFC finding beside a stated failure", async () => {
    const rfc = [{ rule: "sdp-origin-continuity", detail: "the origin changed", gating: true }]
    const result = await judged({ failures: [header("X-Example", "a", "absent")], rfc }, LANE)
    expect([result.status, storedStatusOf(result)]).toEqual(["failure", "fail"])
    expect(result.message).toBe("rfc sdp-origin-continuity: the origin changed")
  })

  it("fails where the lane wrote no lines of its own, every failure stated: no gate is seen to hold", async () => {
    const result = await judged({ failures: [header("X-Example", "a", "absent")], lines: null }, LANE)
    expect(result.status).toBe("failure")
  })

  it("fails where the audit is missing or does not read, every failure stated, as it does with nothing stated", async () => {
    const failures = [header("X-Example", "a", "absent")]
    for (const rfc of [null, "{ not json"]) {
      const result = await judged({ failures, rfc }, LANE)
      expect([rfc === null ? "missing" : "unreadable", result.status]).toEqual([rfc === null ? "missing" : "unreadable", "failure"])
      expect(statedLinesOf(result)).toHaveLength(1)
    }
  })

  it("fails where the lane answered no call line, every failure stated: an empty list or a gate alone", async () => {
    const failures = [header("X-Example", "a", "absent")]
    for (const lines of [[], [{ name: "cleanup", source: "lane gate", answer: "pass" }]]) {
      const result = await judged({ failures, lines }, LANE)
      expect([lines.length, result.status]).toEqual([lines.length, "failure"])
    }
  })

  it("keeps the deciding call line on a pass with stated differences, passing, its stated lines beside it", async () => {
    const result = await judged({ failures: [header("X-Example", "a", "absent")] }, LANE)
    const lines = caseResultOf([], result).verifications ?? []
    expect(lines.filter((line) => line.name === "call").map((line) => [line.answer, line.stated === true])).toEqual([
      ["pass", false],
      ["fail", true]
    ])
    expect(storedStatusOf(result)).toBe("pass, with stated differences")
  })

  it("judges the same bundle as before on a lane stating nothing", async () => {
    const failures = [header("X-Example", "a", "absent")]
    for (const differences of [undefined, LaneDifferences.NONE]) {
      const result = await judged({ failures }, differences)
      expect([result.status, storedStatusOf(result), statedLinesOf(result)]).toEqual(["failure", "fail", []])
      expect(result.checks.every((check) => check.stated === undefined)).toBe(true)
    }
  })

  it("is a plain pass where nothing failed", async () => {
    const result = await judged({ failures: [] }, LANE)
    expect([result.status, storedStatusOf(result), result.checks, result.message]).toEqual(["pass", "pass", [], ""])
  })
})
