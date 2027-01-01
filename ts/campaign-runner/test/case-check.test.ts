/**
 * A case's check in code beside what else judges its cell: it stands down no
 * other line, it runs once for each attempt of a cell whose calls were judged,
 * and a cell it fails is replayed again as any failed one is.
 */
import { NodeServices } from "@effect/platform-node"
import type { CallView } from "@sip/rig"
import * as LaneDifferences from "@sip/rig/lane-differences"
import * as Results from "@sip/store/campaign-results"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { caseResultOf, storedOutcomeOf } from "../src/case-result.js"
import type { Cell, CellResult } from "../src/cell.js"
import { statedOf } from "../src/line-text.js"
import { judgeAll } from "../src/replay.js"
import { type Phases, run } from "../src/run.js"

const made: Array<string> = []

afterEach(() => {
  for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true })
})

const cell = (check: CallView.CaseCheck, retries = 0): Cell => ({
  id: "c",
  ref: "c",
  subcase: "",
  retries,
  tags: [],
  alone: false,
  heal: { healMs: 0, healRealClockOnSimulatedMs: 0 },
  checked: [],
  source: { file: "cases/c.ts", text: "" },
  locks: [],
  needs: [],
  dir: "",
  endpoints: ["alice", "bob"],
  called: ["bob"],
  planes: ["signalling"],
  egress: "bob",
  check
})

/** The bundle of a call that ran and passed, but for the audit's `findings`. */
const bundleOf = (findings: ReadonlyArray<object> = []): string => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "case-check-"))
  made.push(dir)
  const write = (file: string, value: unknown) => fs.writeFileSync(path.join(dir, file), JSON.stringify(value))
  write("verdict.json", { case: "c", lane: "hosted", status: "ok", failures: [] })
  write("verifications.json", [{ name: "call", source: "interpreter", answer: "pass" }])
  write("rfc.json", { status: "audited", findings })
  return dir
}

const PACK = {
  typer: ({ rfc }: { readonly rfc: ReadonlyArray<{ readonly rule: string; readonly detail: string; readonly gating: boolean }> }) =>
    Effect.succeed(rfc.filter(({ gating }) => gating).map(({ detail, rule }): Results.Check => (
      { anchor: "rfc", field: rule, expected: "no gating finding", seen: detail, said: null, side: null }
    )))
}

/** `one` judged on a lane whose replay of it ended `code`, its bundle holding the audit's `findings`. */
const judged = (one: Cell, code = 0, findings: ReadonlyArray<object> = []) =>
  Effect.gen(function*() {
    const [result] = yield* judgeAll(
      PACK,
      { bundled: () => Effect.void },
      "hosted",
      { chain: { media: false } as never, differences: LaneDifferences.NONE },
      [{ cell: one, spec: "", bundle: bundleOf(findings), locks: [] }],
      {
        value: [{ code, summary: "", startedAt: new Date(0) }],
        dirty: undefined,
        gates: [],
        sutDied: undefined,
        deadHost: undefined,
        judged: true,
        contexts: undefined,
        box: [],
      connections: [],
        interrupted: 0,
        hosted: true,
        collected: [],
        leftChanged: []
      },
      { landed: () => Effect.void }
    )
    return result!
  }).pipe(Effect.provide(NodeServices.layer))

/** The deciding lines of `result` as the store holds them. */
const linesOf = (result: CellResult) =>
  (caseResultOf([], result).verifications ?? []).filter((line) => line.informative !== true).map(({ answer, message, name }) => [name, answer, message])

describe("a case's check in code", () => {
  it("leaves a cell failed by the audit where it finds nothing, and adds its own line where it finds something", async () => {
    const finding = { rule: "to-tag", detail: "the 200 has no To tag", gating: true }
    const passing = await Effect.runPromise(judged(cell(() => []), 1, [finding]))
    expect(storedOutcomeOf([], passing)).toBe("failure")
    expect(linesOf(passing)).toEqual([["call", "pass", undefined], ["rfc-audit", "fail", "rfc to-tag"], ["case-check", "pass", undefined]])

    const both = await Effect.runPromise(judged(cell(() => ["no ring"]), 1, [finding]))
    expect(linesOf(both)).toEqual([["call", "pass", undefined], ["rfc-audit", "fail", "rfc to-tag"], ["case-check", "fail", "no ring"]])
    expect(both.collected?.filter(({ name }) => name === "case-check").map(statedOf)).toEqual(["case-check: no ring"])
  })

  it("does not run where no call was judged", async () => {
    let ran = 0
    const result = await Effect.runPromise(judged(cell(() => {
      ran += 1
      return []
    }), 2))
    expect([result.status, ran, result.collected]).toEqual(["error", 0, undefined])
  })

  it("has the cell replayed again where it fails, once for each attempt", async () => {
    let ran = 0
    const flaky = cell(() => (++ran === 1 ? ["no ring"] : []), 2)
    let kept: ReadonlyArray<CellResult> = []
    const phases: Phases<never> = {
      hold: () => Effect.succeed({ callsEnded: Effect.void, afterCalls: Effect.void }),
      provision: Effect.void,
      setup: (body) => Effect.map(body, (value) => ({ value, labLeftChanged: false })),
      collectors: (_cells, replays) => Effect.map(replays, (results) => ({ results, leftChanged: [], unanswered: [] })),
      compile: Effect.succeed({ cells: [flaky], broken: [] }),
      replay: (_lane, cells) => Effect.map(Effect.forEach(cells, (one) => judged(one)), (results) => ({ results })),
      laneKept: () => Effect.void,
      report: ({ results }) => Effect.sync(() => void (kept = results))
    }
    expect(await Effect.runPromise(run(["hosted"], phases, []))).toBe(0)
    expect(ran).toBe(2)
    expect(kept[0]?.attempts?.map(({ kept, status }) => [status, kept])).toEqual([["failure", false], ["pass", true]])
  })
})
