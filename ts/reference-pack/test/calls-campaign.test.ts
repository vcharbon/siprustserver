/**
 * The calls of `calls/` run by the base's campaign run on the reference pack's simulated lane,
 * named by `--sources` as another pack names them, by their absolute paths: each cell compiles,
 * its document passing the pivot schema lint, and passes, each one plain replay process on a
 * paused clock carrying the signalling, the media of a cell asking for it not exercised there.
 * The suite builds and drops its OWN database (`@sip/store/test-server`).
 *
 * The replay and lint binaries are found as the reference campaign's are
 * (`reference-campaign.test.ts`); `TOOLCHAIN_TEST_SKIP=1` skips the suite.
 */
import { NodeServices } from "@effect/platform-node"
import { BaseCampaign, manifestOf } from "@sip/siprig/base-campaign"
import { layerOf } from "@sip/siprig/base-campaign-services"
import { CampaignResults, CampaignRuns, Jobs } from "@sip/store"
import { layerFromUrl } from "@sip/store/client"
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import mediaMatrix from "../calls/media-matrix.ts"

const PACK = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const CHECKOUT = path.resolve(PACK, "../..")

const binary = (variable: string, fallback: string): string => process.env[variable] ?? path.join(CHECKOUT, fallback)
const REPLAY = binary("REPLAY_BIN", "target/debug/pivot-replay")
const PIVOT_SCHEMA = binary("PIVOT_SCHEMA_BIN", "target/release/pivot-schema")

const skipping = process.env["TOOLCHAIN_TEST_SKIP"] === "1"
for (const [variable, file] of [["REPLAY_BIN", REPLAY], ["PIVOT_SCHEMA_BIN", PIVOT_SCHEMA]] as const) {
  if (!skipping && !fs.existsSync(file)) {
    throw new Error(`no binary at ${file}: build it, name one with ${variable}, or skip the binary-bound suites with TOOLCHAIN_TEST_SKIP=1`)
  }
}

/** Every source of `calls/`, by its absolute path. */
const SOURCES = ["alice-calls-bob", "called-party-hangs-up", "caller-cancels", "early-media", "forked-early-dialogs", "hold-and-resume", "media-matrix", "near-raw", "raw-invite", "raw-messages", "ring-in-time", "telephone-events"]
  .map((name) => path.join(PACK, "calls", `${name}.ts`))

/** The cases stating a message no stack writes. */
const STATED: ReadonlyArray<string> = [
  "content length past the body",
  "no call id",
  "no max forwards",
  "no sip",
  "raw cancel",
  "raw invite",
  "raw refusal",
  "stray bye"
]

/** The cases that ask for their signalling alone: no party talks. */
const SILENT: ReadonlyArray<string> = ["alice calls bob, who is busy", "caller cancels while it rings", "ring in time", ...STATED]

const SCRATCH = await scratch("calls_campaign_test")
const work = fs.mkdtempSync(path.join(os.tmpdir(), "calls-campaign-"))

beforeAll(async () => {
  if (!served) return
  await fresh(SCRATCH)
  await on(SCRATCH, migrated)
})

afterAll(async () => {
  fs.rmSync(work, { recursive: true, force: true })
  if (served) await drop(SCRATCH)
})

/** The base campaign run of `SOURCES` on the simulated lane: its exit code and the run the store holds of it. */
const campaign = Effect.gen(function*() {
  const manifest = yield* manifestOf(PACK)
  const services = layerOf(layerFromUrl(urlFor(SCRATCH)), path.join(work, "sessions"), {
    env: "calls-test",
    checkout: CHECKOUT,
    pack: { dir: PACK, manifest }
  })
  return yield* Effect.gen(function*() {
    const job = yield* (yield* Jobs.Service).create({ kind: "campaign", args: {}, createdBy: "calls-test" })
    const code = yield* BaseCampaign.run({
      pack: PACK,
      workspace: undefined,
      lanes: "simulated",
      out: path.join(work, "run"),
      runs: work,
      junit: undefined,
      job,
      env: "calls-test",
      site: "http://127.0.0.1:5175",
      replay: REPLAY,
      runner: binary("B2BUA_RUNNER_BIN", "target/debug/b2bua-runner"),
      pivotSchema: PIVOT_SCHEMA,
      collection: undefined,
      setup: [],
      sources: SOURCES
    })
    const runs = yield* (yield* CampaignRuns.Service).read("reference", { limit: 1 })
    return { code, run: runs[0] }
  }).pipe(Effect.provide(services))
}).pipe(Effect.provide(NodeServices.layer))

describe.skipIf(!served || skipping)("the calls on the simulated lane", () => {
  it("passes every cell of every source, the media a cell asks for not exercised there", async () => {
    const { code, run } = await Effect.runPromise(campaign)
    expect(code).toBe(0)
    expect(run?.lanes.map((lane) => [lane.lane, lane.status])).toEqual([["simulated", "done"]])
    const results = run!.lanes[0]!.results
    const matrix = mediaMatrix.map((cell) => cell.document.case.title)
    expect(new Set(matrix).size).toBe(matrix.length)
    const answers = new Map(results.map((result) => [CampaignResults.caseNameOf(result.caseId).ref, result.passed]))
    expect(matrix.filter((name) => answers.get(name) !== true)).toEqual([])
    expect([...answers].filter(([name]) => STATED.includes(name)).sort()).toEqual(STATED.map((name) => [name, true]))
    expect([...answers].filter(([name]) => !matrix.includes(name) && !STATED.includes(name))).toEqual([
      ["alice calls bob", true],
      ["alice calls bob, who is busy", true],
      ["called party hangs up", true],
      ["called party hangs up after offering again", true],
      ["caller cancels while it rings", true],
      ["early media, bob talks before he answers", true],
      ["forked early dialogs, the ringing fork answers", true],
      ["hold and resume", true],
      ["ring in time", true],
      ["telephone events both ways", true]
    ])
    for (const result of results) {
      const name = CampaignResults.caseNameOf(result.caseId).ref
      const planes = result.verifications.filter((line) => line.name === "planes" && line.answer !== "pass").map((line) => line.answer)
      expect(planes, name).toEqual(SILENT.includes(name) ? [] : ["not-checkable"])
    }
  })
})
