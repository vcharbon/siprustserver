/**
 * The campaign record against a real postgres: a campaign run's lanes, their
 * case results and the failed checks their verification lines state read back
 * as written, each result as its outcome; the target and what each case says
 * of itself read back as the pack wrote them, the target merged key by key;
 * every attempt of a retried cell and the kept cells of a lane's bundle; the
 * latest runs of one environment; the result reset emptying the record. The
 * suite builds and drops its own database.
 */
import type { Verification } from "@sip/contracts"
import * as Effect from "effect/Effect"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import * as CampaignResults from "../src/campaign-results.js"
import * as CampaignRuns from "../src/campaign-runs.js"
import * as Client from "../src/client.js"
import type * as Model from "../src/model.js"
import * as ResultReset from "../src/result-reset.js"
import * as Runs from "../src/runs.js"
import * as Sessions from "../src/sessions.js"
import * as Server from "./server.js"

const SCRATCH = await Server.scratch("store_campaign_runs_test")
const CAMPAIGN = "campaign"

type Services = CampaignRuns.Service | ResultReset.Service | Runs.Service | SqlClient

const withStore = <A, E>(effect: Effect.Effect<A, E, Services>): Promise<A> =>
  Effect.runPromise(
    effect.pipe(
      Effect.provide([CampaignRuns.layer, ResultReset.layer, Runs.layer]),
      Effect.provide(Sessions.layer("/w")),
      Effect.provide(Client.layerFromUrl(Server.urlFor(SCRATCH)))
    )
  )

const result = (caseId: string, rest: Partial<Model.CaseResult>): Model.CaseResult => ({
  caseId,
  passed: true,
  verdict: "ok",
  skipped: null,
  failedStep: null,
  rfcGating: null,
  mainError: null,
  classification: null,
  document: null,
  ...rest
})

const NO_SELECTION = { allow: [], lanes: {} }

/** A run of `capture` opened with nothing but its directory and scope. */
const bare = (capture: string, dir: string, scope: string | null = null, env: string | null = null) => ({
  capture,
  env,
  branch: null,
  seed: null,
  dir,
  scope,
  selection: NO_SELECTION,
  target: {}
})

const ROUTE = CampaignResults.caseIdOf("cases/route/incoming", "caller_bye")
const REJECT = CampaignResults.caseIdOf("cases/reject/outgoing", "immediate")
const REFUSED = CampaignResults.caseIdOf("cases/limit/one", "caller_bye+immediate")
const UNPORTED = CampaignResults.caseIdOf("cases/other/unported")

const PAI: CampaignResults.Check = {
  anchor: "B1 INVITE",
  field: "pai.uri",
  expected: "sip:+15550100@example.com;user=phone",
  seen: "sip:+15550100@127.0.0.1;user=phone",
  said: "pai = <sip:+15550100@example.com;user=phone>",
  side: "sut",
  compare: "value",
  step: "s3",
  failure: 0
}
const REAPED: CampaignResults.Check = {
  anchor: "post-run cleanup",
  field: "sut.reaped",
  expected: "every call removed",
  seen: null,
  said: null,
  side: null,
  compare: "statement",
  failure: 1
}

/** `check` as a failing line of verification `name`. */
const failing = (name: string, check: CampaignResults.Check): Verification.Verification => ({
  name,
  source: name === "call" ? "interpreter" : "lane gate",
  answer: "fail",
  message: `${check.anchor} ${check.field}`,
  detail: CampaignResults.detailOf(check)
})

beforeAll(async () => {
  if (!Server.served) return
  await Server.fresh(SCRATCH)
  await Server.on(SCRATCH, Server.migrated)
})

afterAll(async () => {
  if (!Server.served) return
  await Server.drop(SCRATCH)
})

describe.skipIf(!Server.served)("the campaign record", () => {
  it("reads a run's lanes, results and failed checks back, each result as its outcome", () =>
    withStore(Effect.gen(function*() {
      const runs = yield* Runs.Service
      const store = yield* CampaignRuns.Service
      const selection = { allow: ["very-long"], lanes: { real: ["stops-service"], fake: [] } }
      const id = yield* store.open({
        capture: CAMPAIGN,
        env: "dev-test",
        branch: "feat/x",
        seed: "seed-1",
        dir: "/runs/one",
        scope: null,
        selection,
        target: { version: "backend:v1.2.3" }
      })
      const fake = yield* runs.open({ capture: CAMPAIGN, lane: "fake", mode: "provisioned", sessionDir: `/w/${CAMPAIGN}` })
      const real = yield* runs.open({ capture: CAMPAIGN, lane: "real", mode: "provisioned", sessionDir: `/w/${CAMPAIGN}` })
      yield* store.link(id, fake.id)
      yield* store.link(id, real.id)
      yield* runs.finish({
        id: fake.id,
        status: "done",
        cases: [
          result(ROUTE, {
            passed: false,
            verdict: "failed",
            verifications: [failing("call", PAI), failing("cleanup", REAPED)]
          }),
          result(REJECT, {
            verifications: [{ name: "call", source: "interpreter", answer: "pass" }, { ...failing("call", PAI), waived: true }]
          }),
          result(REFUSED, {
            passed: false,
            verdict: "absent",
            mainError: { kind: "refused", rule: CampaignResults.ERROR_RULE, rfc: null, step: null, expected: null, detail: "past the cap" }
          }),
          result(UNPORTED, { passed: false, verdict: "absent", skipped: CampaignResults.NOT_PORTED })
        ]
      })
      yield* store.writeCell(fake.id, ROUTE, { cell: "route--caller_bye", log: { records: 4 } })
      yield* store.writeCell(fake.id, REFUSED, { cell: "limit", log: { missing: "no record names r1" } })
      yield* runs.finish({ id: real.id, status: "error", detail: "provision: database init failed", cases: [] })
      yield* store.finish(id)

      const [read] = yield* store.read(CAMPAIGN, { limit: 1 })
      expect([read!.id, read!.seed, read!.selection, read!.target, read!.about]).toEqual([
        id,
        "seed-1",
        selection,
        { version: "backend:v1.2.3" },
        {}
      ])
      expect(read!.finishedAt).not.toBeNull()
      expect(read!.lanes.map((lane) => [lane.lane, lane.status, lane.detail, lane.bundlePath])).toEqual([
        ["fake", "done", null, `/w/${CAMPAIGN}/run${fake.id}`],
        ["real", "error", "provision: database init failed", `/w/${CAMPAIGN}/run${real.id}`]
      ])
      const results = read!.lanes[0]!.results
      expect(Object.fromEntries(results.map((r) => [r.caseId, CampaignResults.outcomeOf(r)]))).toEqual({
        [ROUTE]: "failure",
        [REJECT]: "pass",
        [REFUSED]: "error",
        [UNPORTED]: "skipped"
      })
      const byId = new Map(results.map((r) => [r.caseId, r]))
      expect(byId.get(ROUTE)!.checks).toEqual([PAI, REAPED])
      expect(byId.get(ROUTE)!.verifications.map((line) => [line.name, line.answer])).toEqual([
        ["call", "fail"],
        ["cleanup", "fail"]
      ])
      expect(byId.get(REJECT)!.checks).toEqual([])
      expect(byId.get(UNPORTED)!.verifications).toEqual([])
      expect([byId.get(ROUTE)!.cell, byId.get(ROUTE)!.log]).toEqual(["route--caller_bye", { records: 4 }])
      expect(byId.get(REFUSED)!.log).toEqual({ missing: "no record names r1" })
      expect([byId.get(UNPORTED)!.cell, byId.get(UNPORTED)!.log]).toEqual([null, null])
      expect(yield* store.captures).toContain(CAMPAIGN)
    })))

  it("merges the target key by key and replaces what each case says of itself", () =>
    withStore(Effect.gen(function*() {
      const store = yield* CampaignRuns.Service
      const id = yield* store.open({ ...bare("about", "/d"), target: { version: "v1", console: "http://127.0.0.1:1" } })
      const about = { title: "A call from an unknown trunk is refused", uses: ["trunk"] }
      yield* store.describe(id, { "cases/old": about })
      yield* store.describe(id, { [REJECT]: about })
      yield* store.target(id, { console: "http://127.0.0.1:2", objects: [{ name: "vpn", id: 1 }] })
      const [read] = yield* store.read("about", { ids: [id] })
      expect(read!.about).toEqual({ [REJECT]: about })
      expect(read!.target).toEqual({ version: "v1", console: "http://127.0.0.1:2", objects: [{ name: "vpn", id: 1 }] })
    })))

  it("reads back every attempt of a cell replayed more than once, the kept one marked, and the kept cells of a bundle", () =>
    withStore(Effect.gen(function*() {
      const runs = yield* Runs.Service
      const store = yield* CampaignRuns.Service
      const id = yield* store.open(bare(CAMPAIGN, "/runs/three", "retried"))
      const lane = yield* runs.open({ capture: CAMPAIGN, lane: "fake", mode: "provisioned", sessionDir: `/w/${CAMPAIGN}` })
      yield* store.link(id, lane.id)
      yield* runs.finish({ id: lane.id, status: "done", cases: [result(ROUTE, {}), result(REJECT, {})] })
      const attempts: ReadonlyArray<CampaignResults.Attempt> = [
        { cell: "route--caller_bye", outcome: "failure", failed: 2, kept: false },
        { cell: null, outcome: "error", failed: 0, kept: false },
        { cell: "route--caller_bye~3", outcome: "pass", failed: 0, kept: true }
      ]
      yield* store.writeCell(lane.id, ROUTE, { cell: "route--caller_bye", log: null })
      yield* store.writeCell(lane.id, ROUTE, { cell: "route--caller_bye~3", log: null, attempts })
      yield* store.writeCell(lane.id, REJECT, { cell: "reject--immediate", log: null })
      const [read] = yield* store.read(CAMPAIGN, { ids: [id] })
      const byId = new Map(read!.lanes[0]!.results.map((r) => [r.caseId, r]))
      expect([byId.get(ROUTE)!.cell, byId.get(ROUTE)!.attempts]).toEqual(["route--caller_bye~3", attempts])
      expect(byId.get(REJECT)!.attempts).toBeUndefined()
      expect(read!.scope).toBe("retried")
      expect(yield* store.keptCells(lane.bundlePath)).toEqual([
        { cell: "reject--immediate", runId: lane.id, caseId: REJECT, lane: "fake" },
        { cell: "route--caller_bye~3", runId: lane.id, caseId: ROUTE, lane: "fake" }
      ])
      expect(yield* store.keptCells(`/w/${CAMPAIGN}/no-such-run`)).toEqual([])
      expect(yield* store.keptCells("/elsewhere/run1")).toEqual([])
    })))

  it("reads one environment's latest runs, an older run asked for among them, full or partial, and names every writer", () =>
    withStore(Effect.gen(function*() {
      const store = yield* CampaignRuns.Service
      const open = (env: string, scope: string | null = null) => store.open(bare("older", "/d", scope, env))
      const old = yield* open("env-a")
      yield* open("env-b")
      const latest = yield* open("env-a")
      const ids = (read: ReadonlyArray<CampaignRuns.StoredRun>) => read.map((r) => r.id)
      expect(ids(yield* store.read("older", { limit: 1, env: "env-a" }))).toEqual([latest])
      expect(ids(yield* store.read("older", { limit: 1, env: "env-a", include: old }))).toEqual([latest, old])
      expect(yield* store.envs("older")).toEqual(["env-a", "env-b"])
      const partial = yield* open("env-a", "cases/x [a]")
      expect(ids(yield* store.read("older", { limit: 1, env: "env-a", partial: false }))).toEqual([latest])
      expect(ids(yield* store.read("older", { limit: 5, env: "env-a", partial: true }))).toEqual([partial])
    })))

  it("answers each cell's status and outcome as the full read gives them, every status among them", () =>
    withStore(Effect.gen(function*() {
      const runs = yield* Runs.Service
      const store = yield* CampaignRuns.Service
      const id = yield* store.open(bare("outcomes", "/runs/outcomes"))
      const lane = yield* runs.open({ capture: "outcomes", lane: "fake", mode: "provisioned", sessionDir: "/w/outcomes" })
      yield* store.link(id, lane.id)
      const line = (answer: Verification.Answer, marks: Partial<Verification.Verification> = {}): Verification.Verification => ({
        name: `${answer} line`,
        source: "interpreter",
        answer,
        ...marks
      })
      const cases: ReadonlyArray<Model.CaseResult> = [
        result("c/pass", { verifications: [line("pass"), line("pass")] }),
        result("c/fail", { passed: false, verifications: [line("pass"), failing("call", PAI)] }),
        result("c/still", { passed: false, verifications: [failing("call", PAI), line("pending")] }),
        result("c/so-far", { verifications: [line("pass"), line("pending")] }),
        result("c/unverified", { verifications: [line("pass"), line("not-checkable")] }),
        result("c/undecided", { verifications: [line("pass", { informative: true }), line("not-checked")] }),
        result("c/waived", { verifications: [line("pass"), { ...failing("call", PAI), waived: true }] }),
        result("c/informative", { verifications: [line("pass"), line("fail", { informative: true })] }),
        result("c/stated", { verifications: [line("pass"), { ...failing("call", PAI), stated: true }] }),
        result("c/stated-only", { verifications: [{ ...failing("call", PAI), stated: true }] }),
        result("c/stated-beside-fail", {
          passed: false,
          verifications: [{ ...failing("call", PAI), stated: true }, failing("cleanup", REAPED)]
        }),
        result("c/unchecked", { skipped: `${CampaignResults.NOT_CHECKABLE}: no claim`, verifications: [line("pass")] }),
        result("c/refused", {
          passed: false,
          verdict: "absent",
          mainError: { kind: "refused", rule: CampaignResults.ERROR_RULE, rfc: null, step: null, expected: null, detail: "cap" }
        }),
        result("c/unported", { passed: false, verdict: "absent", skipped: CampaignResults.NOT_PORTED }),
        result("c/excluded", { passed: false, verdict: "absent", skipped: `${CampaignResults.EXCLUDED}: very-long` })
      ]
      yield* runs.finish({ id: lane.id, status: "done", cases })
      const [full] = yield* store.read("outcomes", { ids: [id] })
      const expected = full!.lanes[0]!.results.map((r) => [r.caseId, CampaignResults.statusOf(r), CampaignResults.outcomeOf(r)])
      const answered = (yield* store.outcomes([lane.id])).map((cell) => [cell.caseId, cell.status, cell.outcome])
      expect(answered).toEqual(expected)
      const statusOf = (caseId: string) => answered.find(([answeredId]) => answeredId === caseId)?.[1]
      expect(["c/stated", "c/stated-only", "c/stated-beside-fail"].map(statusOf)).toEqual([
        "pass, with stated differences",
        "unverified",
        "fail"
      ])
      expect(new Set(expected.map(([, status]) => status))).toEqual(
        new Set([
          "pass",
          "pass, with stated differences",
          "fail",
          "fail, still verifying",
          "ok so far",
          "unverified",
          "error",
          "not ported",
          "excluded"
        ])
      )
      expect((yield* store.outcomes([lane.id], ["c/fail", "c/pass"])).map((cell) => cell.caseId)).toEqual(["c/fail", "c/pass"])
      expect(yield* store.outcomes([])).toEqual([])
    })))

  it("reads thin lines, the results of some cases or of one ref, an about without the keys asked, or no result", () =>
    withStore(Effect.gen(function*() {
      const runs = yield* Runs.Service
      const store = yield* CampaignRuns.Service
      const id = yield* store.open(bare("scoped", "/runs/scoped"))
      const lane = yield* runs.open({ capture: "scoped", lane: "fake", mode: "provisioned", sessionDir: "/w/scoped" })
      yield* store.link(id, lane.id)
      const passing: Verification.Verification = {
        name: "call",
        source: "interpreter",
        answer: "pass",
        message: "every step",
        detail: { step: "s1" }
      }
      const one = CampaignResults.caseIdOf("cases/one", "a")
      const long = "x".repeat(CampaignRuns.THIN_DETAIL + 10)
      const sibling = CampaignResults.caseIdOf("cases/one", "b")
      const prefixed = CampaignResults.caseIdOf("cases/one-more", "a")
      yield* runs.finish({
        id: lane.id,
        status: "done",
        cases: [
          result(one, {
            passed: false,
            verifications: [passing, failing("call", PAI)],
            mainError: { kind: "failure", rule: CampaignResults.ERROR_RULE, rfc: null, step: null, expected: null, detail: long }
          }),
          result(sibling, { verifications: [passing] }),
          result(prefixed, { verifications: [passing] })
        ]
      })
      yield* store.describe(id, {
        "cases/one": { title: "one", source: { file: "one.ts", text: "x" } },
        "cases/one-more": { title: "more" }
      })
      const [thin] = yield* store.read("scoped", { ids: [id], lines: "thin", caseIds: [one] })
      const [cell] = thin!.lanes[0]!.results
      expect(thin!.lanes[0]!.results.map((r) => r.caseId)).toEqual([one])
      expect(cell!.verifications).toEqual([
        { name: "call", source: "interpreter", answer: "pass" },
        { name: "call", source: "interpreter", answer: "fail", detail: CampaignResults.detailOf(PAI) }
      ])
      expect([CampaignResults.statusOf(cell!), cell!.checks]).toEqual(["fail", [PAI]])
      expect(cell!.errorDetail).toBe(long.slice(0, CampaignRuns.THIN_DETAIL))
      expect(Object.keys(thin!.about)).toEqual(["cases/one"])

      const [ref] = yield* store.read("scoped", { ids: [id], ref: "cases/one", about: { omit: ["source"] } })
      expect(ref!.lanes[0]!.results.map((r) => r.caseId)).toEqual([one, sibling])
      expect(ref!.lanes[0]!.results[1]!.verifications).toEqual([passing])
      expect(ref!.lanes[0]!.results[0]!.errorDetail).toBe(long)
      expect(ref!.about).toEqual({ "cases/one": { title: "one" } })

      const [bareRun] = yield* store.read("scoped", { ids: [id], results: false, about: false })
      expect([bareRun!.lanes.map((l) => [l.lane, l.results.length]), bareRun!.about]).toEqual([[["fake", 0]], {}])
    })))

  it("reads headers with each lane's result count, the runs before or after one, the oldest first where asked", () =>
    withStore(Effect.gen(function*() {
      const runs = yield* Runs.Service
      const store = yield* CampaignRuns.Service
      const open = () => store.open(bare("headed", "/d", null, "env-a"))
      const first = yield* open()
      const second = yield* open()
      const third = yield* open()
      const lane = yield* runs.open({ capture: "headed", lane: "fake", mode: "provisioned", sessionDir: "/w/headed" })
      yield* store.link(second, lane.id)
      yield* runs.finish({ id: lane.id, status: "done", cases: [result(ROUTE, {}), result(REJECT, {})] })
      const ids = (read: ReadonlyArray<{ readonly id: number }>) => read.map((r) => r.id)
      const [header] = yield* store.headers("headed", { ids: [second] })
      expect([header!.id, header!.target, header!.lanes.map((l) => [l.lane, l.results])]).toEqual([second, {}, [["fake", 2]]])
      expect(ids(yield* store.headers("headed", { limit: 5, before: third }))).toEqual([second, first])
      expect(ids(yield* store.headers("headed", { limit: 5, after: first }))).toEqual([third, second])
      expect(ids(yield* store.headers("headed", { limit: 1, after: first, oldest: true }))).toEqual([second])
      expect(ids(yield* store.headers("headed", { limit: 1, env: "env-a", before: second, include: third }))).toEqual([third, first])
    })))

  it("names the runs holding a case ref, the run asked among them whatever its age, and counts them all", () =>
    withStore(Effect.gen(function*() {
      const runs = yield* Runs.Service
      const store = yield* CampaignRuns.Service
      const held = []
      for (const caseId of [ROUTE, REJECT, ROUTE, ROUTE]) {
        const id = yield* store.open(bare("refs", "/d", null, "env-a"))
        const lane = yield* runs.open({ capture: "refs", lane: "fake", mode: "provisioned", sessionDir: "/w/refs" })
        yield* store.link(id, lane.id)
        yield* runs.finish({ id: lane.id, status: "done", cases: [result(caseId, {})] })
        if (caseId === ROUTE) held.push(id)
      }
      const ref = CampaignResults.caseNameOf(ROUTE).ref
      expect(yield* store.refRuns("refs", ref, { limit: 2 })).toEqual({ ids: [held[2], held[1]], total: 3 })
      expect(yield* store.refRuns("refs", ref, { limit: 1, env: "env-a", include: held[0] })).toEqual({
        ids: [held[2], held[0]],
        total: 3
      })
      expect(yield* store.refRuns("refs", ref, { limit: 2, env: "env-b" })).toEqual({ ids: [], total: 0 })
    })))

  it("is emptied whole by the result reset", () =>
    withStore(Effect.gen(function*() {
      const runs = yield* Runs.Service
      const store = yield* CampaignRuns.Service
      const reset = yield* ResultReset.Service
      const sql = yield* SqlClient
      const id = yield* store.open(bare("reset", "/runs/reset"))
      const lane = yield* runs.open({ capture: "reset", lane: "fake", mode: "provisioned", sessionDir: "/w/reset" })
      yield* store.link(id, lane.id)
      yield* store.describe(id, { [ROUTE]: { title: "t" } })
      yield* runs.finish({ id: lane.id, status: "done", cases: [result(ROUTE, {})] })
      yield* store.writeCell(lane.id, ROUTE, { cell: "c", log: null })
      yield* store.finish(id)
      const plan = yield* reset.execute({})
      expect(plan.emptied).toEqual(
        expect.arrayContaining(["campaign_case_about", "campaign_cells", "campaign_run_lanes", "campaign_runs"])
      )
      const [left] = yield* sql<Record<string, string>>`
        SELECT (SELECT count(*) FROM campaign_runs) AS runs, (SELECT count(*) FROM campaign_run_lanes) AS lanes,
               (SELECT count(*) FROM campaign_cells) AS cells, (SELECT count(*) FROM campaign_case_about) AS about
      `
      expect(left).toEqual({ runs: "0", lanes: "0", cells: "0", about: "0" })
    })))
})
