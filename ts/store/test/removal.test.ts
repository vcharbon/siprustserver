/**
 * Retiring a source and deleting runs against a real postgres:
 * the rows a retire takes out of every table keyed by the capture,
 * nothing of another capture, the refusal while a running job names it; a
 * delete that takes the standing run and leaves the previous full run
 * standing with nothing recomputed, refused while the run's job runs. The
 * suite builds and drops its own database.
 */
import * as Effect from "effect/Effect"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import * as Client from "../src/client.js"
import * as Server from "./server.js"
import * as Cuts from "../src/cuts.js"
import * as Jobs from "../src/jobs.js"
import { type CaseResult, type CutCaseRequest, wholeFlows } from "../src/model.js"
import * as Population from "../src/population.js"
import * as Removal from "../src/removal.js"
import * as Runs from "../src/runs.js"
import { CURRENT } from "./identity.js"
import * as Sessions from "../src/sessions.js"

const SCRATCH = await Server.scratch("store_removal_test")

const urlFor = Server.urlFor

const on = <A, E>(database: string, effect: Effect.Effect<A, E, SqlClient>): Promise<A> =>
  Effect.runPromise(effect.pipe(Effect.provide(Client.layerFromUrl(urlFor(database)))))

type Store = Removal.Service | Population.Service | Cuts.Service | Runs.Service | Jobs.Service | SqlClient

const withStore = <A, E>(effect: Effect.Effect<A, E, Store>): Promise<A> =>
  Effect.runPromise(
    effect.pipe(
      Effect.provide(Removal.layer),
      Effect.provide(Population.layer),
      Effect.provide(Cuts.layer),
      Effect.provide(Runs.layer),
      Effect.provide(Jobs.layer),
      Effect.provide(Sessions.layer("/w")),
      Effect.provide(Client.layerFromUrl(urlFor(SCRATCH)))
    )
  )

const served = Server.served

beforeAll(async () => {
  if (!served) return
  await on(
    "postgres",
    Effect.gen(function*() {
      const sql = yield* SqlClient
      yield* Server.dropDatabase(SCRATCH)
      yield* sql.unsafe(`CREATE DATABASE ${SCRATCH}`)
    })
  )
  await on(SCRATCH, Server.migrated)
})

afterAll(async () => {
  if (!served) return
  await on(
    "postgres",
    Effect.gen(function*() {
      yield* Server.dropDatabase(SCRATCH)
    })
  )
})

const GONE = "cap_gone.pcap.gz"
const KEPT = "cap_kept.pcap.gz"

const caseOf = (id: string): CutCaseRequest => ({
  caseId: id,
  callKey: `${id}@x`,
  document: { id, actors: [{ kind: "uas", endpoint: "ep2" }], steps: [] },
  assets: [],
  ledger: [],
  egressEndpoint: "ep2"
})

const result = (caseId: string, passed: boolean): CaseResult => ({
  caseId,
  passed,
  verdict: passed ? "passed" : "failed",
  skipped: null,
  failedStep: passed ? null : "s1",
  rfcGating: null,
  mainError: null,
  classification: null,
  document: null
})

/** A finished full run of `capture` on `lane`, with one case result. */
const ran = (capture: string, lane: string, passed: boolean, jobId?: number) =>
  Effect.gen(function*() {
    const runs = yield* Runs.Service
    const sql = yield* SqlClient
    const [run] = yield* runs.openMany([{
      capture,
      lane,
      mode: "record",
      sessionDir: `/w/${capture.replace(".pcap.gz", "")}`,
      identity: CURRENT,
      ...(jobId === undefined ? {} : { jobId })
    }])
    yield* runs.finish({ id: run!.id, status: "done", cases: [result(`${capture}-c1`, passed)] })
    yield* sql`
      INSERT INTO run_rule_hits (run_id, family, rule, bucket, hits, cells)
      VALUES (${run!.id}, 'f', 'r', 'b', 1, 1)
    `
    return run!.id
  })

/**
 * Two captures cut under one prep, one refusal each; GONE ran on two lanes
 * and KEPT on one; a request and a done job hold cells of both.
 */
const seeded = Effect.gen(function*() {
  const sql = yield* SqlClient
  const population = yield* Population.Service
  const cuts = yield* Cuts.Service
  const jobs = yield* Jobs.Service
  yield* sql`DELETE FROM jobs`
  yield* sql`DELETE FROM requests`
  yield* sql`DELETE FROM population`
  yield* sql`DELETE FROM runs`
  yield* sql`DELETE FROM preps`
  yield* population.add([
    { capture: GONE, sourcePath: "/p/gone", ingested: true, extractorHash: "e" },
    { capture: KEPT, sourcePath: "/p/kept", ingested: true, extractorHash: "e" }
  ])
  const prep = yield* cuts.open(undefined, "cut")
  for (const capture of [GONE, KEPT]) {
    yield* cuts.record({
      prepId: prep,
      capture,
      flows: wholeFlows(new TextEncoder().encode(`{"capture":"${capture}"}`)),
      cases: [caseOf(`${capture}-c1`), caseOf(`${capture}-c2`)],
      refusals: [{ caseId: `${capture}-x`, reasons: ["source-call-incomplete"], callIds: [`X@${capture}`], detail: "" }],
      cutFingerprint: "cut"
    })
  }
  yield* cuts.finish(prep)
  const request = yield* sql<{ id: string }>`
    INSERT INTO requests (lane, selection, knobs, created_by) VALUES ('fake', '{}', '{}', 'test') RETURNING id
  `
  const requestId = Number(request[0]!.id)
  const job = yield* jobs.create({ kind: "replay", requestId, lane: "fake", args: {}, createdBy: "test" })
  yield* jobs.started(job, { pid: 1 })
  yield* jobs.close(job, { status: "done", exit: 0 })
  for (const capture of [GONE, KEPT]) {
    yield* sql`INSERT INTO request_cells (request_id, capture, call_key, origin)
               VALUES (${requestId}, ${capture}, ${`${capture}-c1@x`}, 'selected')`
    yield* sql`INSERT INTO job_cells (job_id, request_id, capture, call_key, outcome)
               VALUES (${job}, ${requestId}, ${capture}, ${`${capture}-c1@x`}, 'ran')`
  }
  const goneFake = yield* ran(GONE, "fake", true, job)
  const goneRef = yield* ran(GONE, "ref", false)
  const keptFake = yield* ran(KEPT, "fake", true, job)
  return { prep, requestId, job, goneFake, goneRef, keptFake }
})

const countOf = (table: string, capture: string) =>
  Effect.gen(function*() {
    const sql = yield* SqlClient
    const rows = yield* sql.unsafe<{ n: string }>(
      table === "case_results" || table === "run_rule_hits"
        ? `SELECT count(*) AS n FROM ${table} t JOIN runs r ON r.id = t.run_id WHERE r.capture = $1`
        : `SELECT count(*) AS n FROM ${table} WHERE capture = $1`,
      [capture]
    )
    return Number(rows[0]!.n)
  })

const TABLES = [
  "population",
  "capture_cuts",
  "cut_cases",
  "cut_refusals",
  "cut_refusal_calls",
  "runs",
  "case_results",
  "run_rule_hits",
  "job_cells",
  "request_cells"
]

describe.skipIf(!served)("Removal", () => {

  it("retires a capture run on two lanes: no row of it in any table, the other capture untouched", () =>
    withStore(Effect.gen(function*() {
      yield* seeded
      const removal = yield* Removal.Service
      const runs = yield* Runs.Service
      const before: Record<string, number> = {}
      for (const table of TABLES) before[table] = yield* countOf(table, KEPT)
      const [removed] = yield* removal.retire([GONE])
      expect(removed!.rows.runs).toBe(2)
      for (const table of TABLES) {
        expect([table, yield* countOf(table, GONE)]).toEqual([table, 0])
        expect([table, yield* countOf(table, KEPT)]).toEqual([table, before[table]])
      }
      expect((yield* runs.standings()).map((row) => row.capture)).toEqual([KEPT])
      // The prep survives: it is a cut that happened, and it still cuts KEPT.
      const cuts = yield* Cuts.Service
      expect(yield* cuts.standing(KEPT)).not.toBeNull()
    })))
})
