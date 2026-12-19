/**
 * The base's corpus route replays a cut on the pack's lanes (`@sip/siprig`
 * `replay-cli.ts`, `base-corpus-lanes.ts`, `base-cell-host.ts`): the pack's
 * committed capture ingested and cut by `siprig-source add --cut --wait` in a
 * fresh workspace holding the pack's reference lane, managed, on free
 * addresses, then `siprig-replay --lane <lane> <capture>` run over it.
 *
 * On the simulated lane the call passes: one run row of the capture, done,
 * and the call in the current population's cells (what triage lists),
 * passed; a request of the capture on it (`siprig-request create`) replayed
 * as a job (`siprig-job start replay`) runs the base's own `replay-cli.ts`,
 * to the same cell. On the hosted reference lane the replay judges the call as the
 * base's campaign run judges the same cut on the same lane, step for step:
 * the committed capture carries the `X-Api-Call` its recording dialled with,
 * and a document header outranks the lane's own, so the b-leg is sent where
 * the recording's callee was and the caller's INVITE fails on both routes.
 *
 * The suite builds and drops its OWN database (`@sip/store/test-server`); its
 * binaries are those of `reference-campaign.test.ts`, named by the same
 * variables, and `TOOLCHAIN_TEST_SKIP=1` skips it.
 */
import { NodeServices } from "@effect/platform-node"
import { BaseCampaign, manifestOf } from "@sip/siprig/base-campaign"
import { layerOf } from "@sip/siprig/base-campaign-services"
import { Jobs } from "@sip/store"
import { layerFromUrl } from "@sip/store/client"
import { drop, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { base, CHECKOUT, heldOf, PACK, prepared, REPLAY, RUNNER, SIPFLOW, skipping } from "./base-route.ts"
import { cut, ingest } from "./capture-cut.ts"
import { hostedWorkspace, writtenUnder } from "./hosted-workspace.ts"

const CAPTURE = "basic-call.pcapng"
const PIVOT_SCHEMA = process.env["PIVOT_SCHEMA_BIN"] ?? path.join(CHECKOUT, "target/release/pivot-schema")
const work = fs.mkdtempSync(path.join(os.tmpdir(), "corpus-replay-"))
const placed = { workspace: path.join(work, "ws"), database: await scratch("corpus_replay_test") }

beforeAll(async () => {
  if (!served || skipping) return
  await prepared(placed, `[cut]\ncall_id_derivation = "counter-prefix"\n`)
  await hostedWorkspace(PACK, placed.workspace, writtenUnder(work, "runner"))
  fs.copyFileSync(path.join(PACK, "capture", CAPTURE), path.join(placed.workspace, "pcaps", CAPTURE))
  const added = base(placed, "source-cli.ts", "add", path.join(placed.workspace, "pcaps", CAPTURE), "--cut", "--wait")
  if (added.status !== 0) throw new Error(added.said)
})

afterAll(async () => {
  fs.rmSync(work, { recursive: true, force: true })
  if (served) await drop(placed.database)
})

/** The run rows of `capture` on `lane`, and the cells the current population holds of them. */
const replayedOf = (capture: string, lane: string) =>
  Effect.gen(function*() {
    const sql = yield* SqlClient
    const runs = yield* sql<{ readonly status: string }>`
      SELECT status FROM runs WHERE capture = ${capture} AND lane = ${lane} ORDER BY id`
    const cells = yield* sql<{ readonly caseId: string; readonly passed: boolean; readonly skipped: string | null }>`
      SELECT case_id AS "caseId", passed, skipped FROM current_cells WHERE capture = ${capture} AND lane = ${lane} ORDER BY case_id`
    return { runs, cells }
  })

/** The judgement the store holds of each cell of `capture` on `lane`: its verdict and the step it failed at. */
const judgedOf = (capture: string, lane: string) =>
  Effect.gen(function*() {
    const sql = yield* SqlClient
    return yield* sql<{ readonly passed: boolean; readonly verdict: string; readonly failedStep: string | null }>`
      SELECT cr.passed, cr.verdict, cr.failed_step AS "failedStep"
      FROM case_results cr JOIN runs r ON r.id = cr.run_id
      WHERE r.capture = ${capture} AND r.lane = ${lane} ORDER BY cr.case_id`
  })

/** The base campaign run of the cut at `out` on the workspace's `lane`: its exit code. */
const campaignOf = (out: string, lane: string) =>
  Effect.gen(function*() {
    const manifest = yield* manifestOf(PACK)
    const services = layerOf(layerFromUrl(urlFor(placed.database)), path.join(work, "campaign-sessions"), {
      env: "corpus-replay-test",
      checkout: CHECKOUT,
      pack: { dir: PACK, manifest }
    })
    return yield* Effect.gen(function*() {
      const job = yield* (yield* Jobs.Service).create({ kind: "campaign", args: {}, createdBy: "corpus-replay-test" })
      return yield* BaseCampaign.run({
        pack: PACK,
        workspace: placed.workspace,
        lanes: lane,
        out: path.join(work, "campaign-run"),
        runs: work,
        junit: undefined,
        job,
        env: "corpus-replay-test",
        site: "http://127.0.0.1:5175",
        replay: REPLAY,
        runner: RUNNER,
        pivotSchema: PIVOT_SCHEMA,
        collection: undefined,
        setup: [],
        sources: [out]
      })
    }).pipe(Effect.provide(services))
  }).pipe(Effect.provide(NodeServices.layer))

describe.skipIf(!served || skipping)("the base's corpus route, a replay of a cut", () => {
  it("replays the capture's call on the simulated lane, passed, the call in the current population", async () => {
    const replayed = base(placed, "replay-cli.ts", "--lane", "simulated", CAPTURE)
    expect(replayed.status, replayed.said).toBe(0)
    const caseId = (await on(placed.database, heldOf)).cases[0]!.caseId
    expect(await on(placed.database, replayedOf(CAPTURE, "simulated"))).toEqual({
      runs: [{ status: "done" }],
      cells: [{ caseId, passed: true, skipped: null }]
    })
  })

  it("replays a request's capture on the simulated lane as a replay job, its entry point the base's own", async () => {
    const asked = base(placed, "request-cli.ts", "create", "--lane", "simulated", "--capture", CAPTURE)
    expect(asked.status, asked.said).toBe(0)
    const request = /^request (\d+):/m.exec(asked.said)![1]!
    const started = base(placed, "job-cli.ts", "start", "replay", "--request", request)
    expect(started.status, started.said).toBe(0)
    const job = /^job (\d+): replay of request/m.exec(started.said)![1]!
    const waited = base(placed, "job-cli.ts", "wait", job)
    expect(waited.status, waited.said).toBe(0)
    expect(fs.readFileSync(path.join(placed.workspace, "runs", "_jobs", job, "cmd"), "utf8")).toContain(path.join("siprig", "src", "replay-cli.ts"))
    expect((await on(placed.database, replayedOf(CAPTURE, "simulated"))).cells).toEqual([
      { caseId: (await on(placed.database, heldOf)).cases[0]!.caseId, passed: true, skipped: null }
    ])
  })

  it("judges the capture's call on the hosted reference lane as the campaign judges the same cut there", async () => {
    const replayed = base(placed, "replay-cli.ts", "--lane", "reference", CAPTURE)
    expect(replayed.status, replayed.said).toBe(0)
    const artifacts = path.join(work, "by-hand", "artifacts")
    await ingest(SIPFLOW, artifacts, CAPTURE, path.join(PACK, "capture", CAPTURE))
    const out = path.join(work, "by-hand", "cut")
    cut(artifacts, CAPTURE, out, "counter-prefix")
    expect(await Effect.runPromise(campaignOf(out, "reference"))).toBe(1)
    const judged = await on(placed.database, judgedOf(CAPTURE, "reference"))
    expect(judged).toEqual([{ passed: false, verdict: "failed", failedStep: "s5" }])
    expect(await on(placed.database, judgedOf("reference", "reference"))).toEqual(judged)
  })
})
