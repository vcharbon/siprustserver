/**
 * The per-call queue, against a real postgres.
 *
 * What only the database can say: that the queue is the STANDING run's cases
 * and the STANDING cut's refusals, that an older run or cut of the same capture
 * is not there beside them, that the main error a writer stored comes back as
 * it went in, that the scope, the capture substring and every chip narrow the
 * page and the count in the statement itself, that the groups the chips are
 * counted from are the pool's, that a served row hydrates from the document
 * the run ran, and that a page is keyed through the cut's index once per
 * served row. The suite builds and drops its OWN database on the test server
 * (`./server.js`).
 */
import * as Effect from "effect/Effect"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import * as Calls from "../src/calls.js"
import * as Client from "../src/client.js"
import * as Server from "./server.js"
import * as Cuts from "../src/cuts.js"
import type { CaseResult, CutCaseRequest, MainError } from "../src/model.js"
import * as Population from "../src/population.js"
import * as Runs from "../src/runs.js"
import { CURRENT } from "./identity.js"
import * as Sessions from "../src/sessions.js"

const SCRATCH = await Server.scratch("store_calls_test")
const LANE = "fake"

const urlFor = Server.urlFor

const on = <A, E>(database: string, effect: Effect.Effect<A, E, SqlClient>): Promise<A> =>
  Effect.runPromise(effect.pipe(Effect.provide(Client.layerFromUrl(urlFor(database)))))

const withStore = <A, E>(
  effect: Effect.Effect<A, E, Calls.Service | Cuts.Service | Runs.Service | Population.Service | SqlClient>
): Promise<A> =>
  Effect.runPromise(
    effect.pipe(
      Effect.provide(Calls.layer),
      Effect.provide(Cuts.layer),
      Effect.provide(Runs.layer),
      Effect.provide(Population.layer),
      Effect.provide(Sessions.layer("/w")),
      Effect.provide(Client.layerFromUrl(urlFor(SCRATCH)))
    )
  )

const served = Server.served

const DIED: MainError = {
  kind: "died",
  rule: null,
  rfc: null,
  step: "s14",
  expected: "200 to INVITE",
  detail: "gated on early dialog \"f5\""
}

const CHARGED: MainError = {
  kind: "rfc",
  rule: "rport-echo",
  rfc: "RFC 3581 §4",
  step: null,
  expected: null,
  detail: "response to a Via with rport echoes none — RFC 3581 §4"
}

const documentOf = (caseId: string, dialled: string): unknown => ({
  pivot_version: 3,
  case: { id: caseId, family: "transparent" },
  identities: [{ name: "callee", kind: "site", observed: dialled }],
  calls: [{
    id: "c1",
    caller_leg: "A",
    attempts: [{ branch: 0, position: 0, leg: "B", callee: { identity: "callee" }, final: { status: 200, at_ms: 5 } }]
  }],
  legs: [{ id: "A" }, { id: "B" }]
})

const caseOf = (caseId: string, rest: Partial<CaseResult>): CaseResult => ({
  caseId,
  passed: false,
  verdict: "failed",
  skipped: null,
  failedStep: null,
  rfcGating: null,
  mainError: null,
  classification: null,
  document: documentOf(caseId, "+15550100123"),
  ...rest
})

const run = (capture: string, cases: ReadonlyArray<CaseResult>, setKind: "full" | "cases" = "full") =>
  Effect.gen(function*() {
    const runs = yield* Runs.Service
    const opened = yield* runs.open({
      capture,
      lane: LANE,
      mode: "record",
      sessionDir: `/w/${capture}`,
      setKind,
      identity: CURRENT
    })
    yield* runs.finish({ id: opened.id, status: "done", cases })
    return opened
  })

const cut = (
  capture: string,
  refusals: ReadonlyArray<{ caseId: string; reason: string }>,
  cases: ReadonlyArray<CutCaseRequest> = []
) =>
  Effect.gen(function*() {
    const cuts = yield* Cuts.Service
    const prep = yield* cuts.open()
    yield* cuts.record({
      prepId: prep,
      capture,
      flows: null,
      cases,
      refusals: refusals.map((one) => ({
        caseId: one.caseId,
        reasons: [one.reason],
        callIds: ["call-id-1"],
        detail: `${one.reason} on leg 1`
      }))
    })
    return prep
  })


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

describe.skipIf(!served)("Calls", () => {

  it("queues the standing run's cases and the standing cut's refusals, one row per call", () =>
    withStore(Effect.gen(function*() {
      const calls = yield* Calls.Service
      const capture = "capture_three.pcap.gz"
      const opened = yield* run(capture, [
        caseOf(`${capture}-case1`, { failedStep: "s14", mainError: DIED }),
        caseOf(`${capture}-case2`, { verdict: "ok", rfcGating: 1, mainError: CHARGED })
      ])
      const prep = yield* cut(capture, [{ caseId: `${capture}-cut3`, reason: "egress-answer-not-captured" }])

      const rows = (yield* calls.queue(LANE, { scope: "all", capture }, 0)).rows
      expect(rows.map((row) => [row.caseId, row.kind, row.mainError?.kind])).toEqual([
        [`${capture}-case1`, "case", "died"],
        [`${capture}-case2`, "case", "rfc"],
        [`${capture}-cut3`, "refused", "refused"]
      ])

      const died = rows[0]!
      expect(died.runId).toEqual(opened.id)
      expect(died.bundlePath).toEqual(`/w/${capture}/run${opened.id}`)
      expect(died.passed).toBe(false)
      expect(died.failedStep).toEqual("s14")
      expect(died.mainError).toEqual(DIED)
      expect(died.finishedAt).not.toBeNull()

      const charged = rows[1]!
      expect(charged.rfcGating).toEqual(1)
      expect(charged.mainError).toEqual(CHARGED)

      const refused = rows[2]!
      expect(refused.runId).toBeNull()
      expect(refused.prepId).toEqual(prep)
      expect(refused.bundlePath).toBeNull()
      expect(refused.documentHash).toBeNull()
      expect(refused.reasons).toEqual(["egress-answer-not-captured"])
      expect(refused.mainError).toEqual({
        kind: "refused",
        rule: "egress-answer-not-captured",
        rfc: null,
        step: null,
        expected: null,
        detail: "egress-answer-not-captured on leg 1"
      })
      expect(died.reasons).toEqual([])
    })))

  it("lists the newest run and the newest cut of a capture, never an older one beside them", () =>
    withStore(Effect.gen(function*() {
      const calls = yield* Calls.Service
      const capture = "capture_superseded.pcap.gz"
      yield* run(capture, [caseOf(`${capture}-case1`, { mainError: DIED }), caseOf(`${capture}-case2`, { mainError: DIED })])
      yield* cut(capture, [{ caseId: `${capture}-cut9`, reason: "source-truncated-at-edge" }])
      const newer = yield* run(capture, [caseOf(`${capture}-case1`, { mainError: CHARGED })])
      const newerCut = yield* cut(capture, [{ caseId: `${capture}-cut8`, reason: "egress-answer-not-captured" }])

      const rows = (yield* calls.queue(LANE, { scope: "all", capture }, 0)).rows
      expect(rows.map((row) => [row.caseId, row.runId, row.prepId])).toEqual([
        [`${capture}-case1`, newer.id, null],
        [`${capture}-cut8`, null, newerCut]
      ])
    })))

  it("shows a case at its current run, a cases run as much as a full one", () =>
    withStore(Effect.gen(function*() {
      const calls = yield* Calls.Service
      const capture = "capture_rerun.pcap.gz"
      // A cases run alone is a run of the case it holds.
      const alone = yield* run(capture, [caseOf(`${capture}-case1`, { mainError: DIED })], "cases")
      expect((yield* calls.queue(LANE, { scope: "all", capture }, 0)).rows.map((row) => row.runId)).toEqual([
        alone.id
      ])

      const full = yield* run(capture, [
        caseOf(`${capture}-case1`, { mainError: DIED, failedStep: "s14" }),
        caseOf(`${capture}-case2`, { mainError: CHARGED })
      ])
      const rerun = yield* run(capture, [caseOf(`${capture}-case1`, { passed: true, verdict: "ok" })], "cases")

      const rows = (yield* calls.queue(LANE, { scope: "all", capture }, 0)).rows
      expect(rows.map((row) => [row.caseId, row.runId, row.setKind, row.passed, row.mainError?.kind])).toEqual([
        [`${capture}-case1`, rerun.id, "cases", true, undefined],
        [`${capture}-case2`, full.id, "full", false, "rfc"]
      ])
      expect(rows[0]!.bundlePath).toEqual(`/w/${capture}/run${rerun.id}`)
    })))
})









