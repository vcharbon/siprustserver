/**
 * The diff of two campaign runs, read from a real postgres: two runs whose
 * cells and batches answered alike are the same, whatever ran on the box
 * beside one of them; a line that moved is a difference. The suite builds and
 * drops its own database.
 */
import type { Verification } from "@sip/contracts"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import * as Batches from "../src/batches.js"
import * as CampaignDiff from "../src/campaign-diff.js"
import * as CampaignRuns from "../src/campaign-runs.js"
import * as Client from "../src/client.js"
import * as Jobs from "../src/jobs.js"
import * as Runs from "../src/runs.js"
import * as Sessions from "../src/sessions.js"
import * as Server from "./server.js"

const SCRATCH = await Server.scratch("store_campaign_diff_test")

beforeAll(async () => {
  if (!Server.served) return
  await Server.fresh(SCRATCH)
  await Server.on(SCRATCH, Server.migrated)
})

afterAll(async () => {
  if (Server.served) await Server.drop(SCRATCH)
})

const services = Layer.mergeAll(Batches.layer, CampaignRuns.layer, Jobs.layer, Runs.layer).pipe(
  Layer.provideMerge(Layer.mergeAll(Sessions.layer("/w"), Client.layerFromUrl(Server.urlFor(SCRATCH))))
)

const GATE: Verification.Verification = { name: "reaped", source: "batch process", answer: "pass" }
const CALL: Verification.Verification = { name: "call", source: "interpreter", answer: "fail" }
/** What a run states of the box: another run beside it, a high CPU pressure. */
const BOX: ReadonlyArray<Verification.Verification> = ["runs-beside", "cpu-pressure"].map((name) => ({
  name,
  source: "rig",
  answer: "pass",
  informative: true,
  message: `${name}, as measured`
}))

/** A campaign run of one red cell on one lane, its cell and its batch each holding `cell` and `batch`; its id. */
const recorded = (cell: ReadonlyArray<Verification.Verification>, batch: ReadonlyArray<Verification.Verification>) =>
  Effect.gen(function*() {
    const job = yield* (yield* Jobs.Service).create({ kind: "campaign", args: {}, createdBy: "test" })
    const campaigns = yield* CampaignRuns.Service
    const runs = yield* Runs.Service
    const batches = yield* Batches.Service
    const id = yield* campaigns.open({
      capture: "campaign",
      env: null,
      branch: null,
      seed: null,
      dir: "/runs/one",
      scope: null,
      selection: { allow: [], lanes: {} },
      target: {}
    })
    const lane = yield* runs.open({ capture: "campaign", lane: "real", mode: "provisioned", sessionDir: "/w/campaign", jobId: job })
    yield* campaigns.link(id, lane.id)
    yield* batches.close(yield* batches.open({ jobId: job, lane: "real", cells: ["busy"] }), null, batch)
    yield* runs.finish({
      id: lane.id,
      status: "done",
      cases: [{
        caseId: "busy",
        passed: false,
        verdict: "failed",
        skipped: null,
        failedStep: null,
        rfcGating: null,
        mainError: null,
        classification: null,
        document: null,
        verifications: cell
      }]
    })
    yield* campaigns.finish(id)
    return id
  })

/** Whether the diff of the campaign runs `before` and `after` says they are the same, and its lines. */
const diffed = (
  before: ReturnType<typeof recorded>,
  after: ReturnType<typeof recorded>
) =>
  Effect.runPromise(
    Effect.gen(function*() {
      const diff = CampaignDiff.diffOf(yield* CampaignDiff.load(yield* before), yield* CampaignDiff.load(yield* after))
      return { same: CampaignDiff.isSame(diff), said: CampaignDiff.render(diff).join("\n") }
    }).pipe(Effect.provide(services))
  )

describe.skipIf(!Server.served)("the diff of two campaign runs", () => {
  it("is the same where one had another run beside it or a loaded box, on its batch and on its red cell", async () => {
    const { same, said } = await diffed(recorded([CALL], [GATE]), recorded([CALL, ...BOX], [GATE, ...BOX]))
    expect(same, said).toBe(true)
  })

  it("moved where a batch's gate or a cell's line answered otherwise", async () => {
    expect((await diffed(recorded([CALL], [GATE]), recorded([CALL], [{ ...GATE, answer: "fail" }]))).same).toBe(false)
    expect((await diffed(recorded([CALL], [GATE]), recorded([CALL, { ...GATE, source: "rig" }], [GATE]))).same).toBe(false)
  })
})
