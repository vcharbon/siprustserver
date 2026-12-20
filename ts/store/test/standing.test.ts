/**
 * What a (capture, lane) STANDS at, against a real postgres: which run is its
 * latest, which is its last green one, and which of its runs cleanup must keep.
 *
 * Every claim here is about what `standingRows` selects, so none survives a
 * fake. The rule is: only `@current` runs are read, a call stands
 * at its latest `@current` run holding it, and a `cases` run moves exactly the
 * calls it replayed.
 *
 * The suite builds and drops its OWN database, so the server's other databases are
 * never touched (`./server.js`).
 */
import * as Effect from "effect/Effect"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import * as Client from "../src/client.js"
import * as Server from "./server.js"
import { type CaseResult } from "../src/model.js"
import type { RunIdentity } from "../src/run-identity.js"
import * as Runs from "../src/runs.js"
import * as Sessions from "../src/sessions.js"
import { CURRENT, TASK_ENV } from "./identity.js"

const SCRATCH = await Server.scratch("store_standing_test")

const urlFor = Server.urlFor

const on = <A, E>(database: string, effect: Effect.Effect<A, E, SqlClient>): Promise<A> =>
  Effect.runPromise(effect.pipe(Effect.provide(Client.layerFromUrl(urlFor(database)))))

const withRuns = <A, E>(effect: Effect.Effect<A, E, Runs.Service | SqlClient>): Promise<A> =>
  Effect.runPromise(
    effect.pipe(
      Effect.provide(Runs.layer),
      Effect.provide(Sessions.layer("/w")),
      Effect.provide(Client.layerFromUrl(urlFor(SCRATCH)))
    )
  )

const served = Server.served

const LANE = "fake"

const passed = (caseId: string): CaseResult => ({
  caseId,
  passed: true,
  verdict: "ok",
  skipped: null,
  failedStep: null,
  rfcGating: 0,
  mainError: null,
  classification: null,
  document: null
})

const failed = (caseId: string, step = "s3"): CaseResult => ({
  ...passed(caseId),
  passed: false,
  verdict: "failed",
  failedStep: step
})

/**
 * One run of `capture` on `lane`, opened and closed on `cases`; `setKind`
 * absent is the default, `full`, and `identity` absent is `@current`.
 */
const ran = (
  capture: string,
  cases: ReadonlyArray<CaseResult>,
  setKind?: "full" | "cases",
  lane: string = LANE,
  identity: RunIdentity | null = CURRENT,
  status: "done" | "interrupted" = "done"
) =>
  Effect.gen(function*() {
    const runs = yield* Runs.Service
    const opened = yield* runs.open({
      capture,
      lane,
      mode: "record",
      sessionDir: `/w/${capture}`,
      ...(setKind === undefined ? {} : { setKind }),
      ...(identity === null ? {} : { identity })
    })
    yield* runs.finish({ id: opened.id, status, cases })
    return opened
  })

const standingOf = (capture: string) =>
  Effect.flatMap(Runs.Service, (runs) => runs.standing(capture, LANE))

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

describe.skipIf(!served)("a (capture, lane)'s standing", () => {
  it("is its latest run, with the latest green one as its last-ok", () =>
    withRuns(Effect.gen(function*() {
      const capture = "standing_latest.pcap.gz"
      const green = yield* ran(capture, [passed(`${capture}-auto`)])
      const red = yield* ran(capture, [failed(`${capture}-auto`)])

      const standing = yield* standingOf(capture)
      expect(standing?.runId).toBe(red.id)
      expect(standing?.failed).toBe(1)
      expect(standing?.lastOkRunId).toBe(green.id)
      expect(standing?.lastOkBundlePath).toBe(green.bundlePath)
    })))
})

describe.skipIf(!served)("only @current runs are current", () => {
  it("never moves on a task environment's run, green or red", () =>
    withRuns(Effect.gen(function*() {
      const capture = "identity_env.pcap.gz"
      const one = `${capture}-case1`
      const current = yield* ran(capture, [failed(one)])
      yield* ran(capture, [passed(one)], "full", LANE, TASK_ENV)

      const standing = yield* standingOf(capture)
      expect(standing?.runId).toBe(current.id)
      expect(standing?.failed).toBe(1)
      expect(standing?.caseRuns.map((entry) => entry.runId)).toEqual([current.id])
    })))
})

describe.skipIf(!served)("a call stands at its latest @current run", () => {
  it("moves the call a cases run replayed and leaves the others at the full run", () =>
    withRuns(Effect.gen(function*() {
      const capture = "caseset_red.pcap.gz"
      const one = `${capture}-case1`
      const two = `${capture}-case2`
      const green = yield* ran(capture, [passed(one), passed(two)])
      yield* ran(capture, [failed(one), failed(two)])
      const probe = yield* ran(capture, [passed(one)], "cases")

      const standing = yield* standingOf(capture)
      // The probe is the capture's latest run; case two still fails at the full run.
      expect(standing?.runId).toBe(probe.id)
      expect(standing?.failed).toBe(1)
      expect(standing?.caseIds).toEqual([one, two])
      expect(standing?.lastOkRunId).toBe(green.id)
    })))

  it("reads a case's current run on the lane asked for, never across lanes", () =>
    withRuns(Effect.gen(function*() {
      const runs = yield* Runs.Service
      const capture = "caseset_lanes.pcap.gz"
      const one = `${capture}-case1`
      const full = yield* ran(capture, [failed(one)], "full", "lane-a")
      const probe = yield* ran(capture, [passed(one)], "cases", "lane-b")

      const onA = yield* runs.standing(capture, "lane-a")
      expect(onA?.caseRuns.map((entry) => [entry.runId, entry.setKind])).toEqual([[full.id, "full"]])
      const onB = yield* runs.standing(capture, "lane-b")
      expect(onB?.caseRuns.map((entry) => [entry.runId, entry.setKind])).toEqual([[probe.id, "cases"]])
    })))

  it("never stands on an interrupted full run, which is still a case's last run for what it landed", () =>
    withRuns(Effect.gen(function*() {
      const runs = yield* Runs.Service
      const capture = "standing_interrupted.pcap.gz"
      const whole = yield* ran(capture, [passed(`${capture}-auto`), passed(`${capture}-b`)])
      // A whole replay stopped after one cell: the row is `interrupted` with that cell alone.
      const stopped = yield* ran(capture, [failed(`${capture}-b`)], "full", LANE, CURRENT, "interrupted")
      const standing = (yield* standingOf(capture))!
      expect(standing.runId).toBe(whole.id)
      expect(standing.status).toBe("done")
      expect(standing.caseRuns.map((entry) => [entry.caseId, entry.runId, entry.passed])).toEqual([
        [`${capture}-auto`, whole.id, true],
        [`${capture}-b`, stopped.id, false]
      ])
      // Its bundle is kept for as long as it is a case's last run.
      expect([...yield* runs.protectedBundles]).toContain(stopped.bundlePath)
      // A capture whose only whole run was interrupted stands nowhere.
      const alone = "standing_interrupted_alone.pcap.gz"
      yield* ran(alone, [passed(`${alone}-auto`)], "full", LANE, CURRENT, "interrupted")
      expect(yield* standingOf(alone)).toBeNull()
    })))

  it("never stands on, nor bounds the cases by, a full run still in flight", () =>
    withRuns(Effect.gen(function*() {
      const sql = yield* SqlClient
      const runs = yield* Runs.Service
      const capture = "standing_in_flight.pcap.gz"
      const whole = yield* ran(capture, [failed(`${capture}-auto`)])
      // A whole replay opened and not finished: no case of it has landed yet.
      const flying = yield* runs.open({
        capture,
        lane: LANE,
        mode: "record",
        sessionDir: `/w/${capture}`,
        identity: CURRENT
      })
      const standing = (yield* standingOf(capture))!
      expect(standing.runId).toBe(whole.id)
      expect(standing.caseRuns.map((entry) => [entry.caseId, entry.runId])).toEqual([[`${capture}-auto`, whole.id]])
      const current = yield* sql<{ case_id: string; run_id: string }>`
        SELECT case_id, run_id FROM current_cells WHERE capture = ${capture}
      `
      expect(current.map((row) => [row.case_id, Number(row.run_id)])).toEqual([[`${capture}-auto`, whole.id]])
      yield* runs.finish({ id: flying.id, status: "done", cases: [passed(`${capture}-auto`)] })
      expect((yield* standingOf(capture))?.runId).toBe(flying.id)
    })))
})
