/**
 * The reference campaign on a lane stating a `[correlation]`: a standing
 * system, the upstream B2BUA runner started outside the rig, routing every
 * call to the one fixed called address; the lane runs its cells side by side
 * there, told apart by a header each dial carries, a cell keeping its keys a
 * short window past its last step.
 *
 * The base's campaign run passes both cases and exits 0, every dial carrying
 * the header: two at a time, both calls are up at once; one at a time, the
 * next cell starts once the first's call settled, long before its window
 * passed, the batch's `settled` line giving the scheduler its slot back.
 *
 * The suite builds and drops its OWN database (`@sip/store/test-server`); its
 * binaries are those of `reference-campaign.test.ts`, named by the same
 * variables, and `TOOLCHAIN_TEST_SKIP=1` skips it.
 */
import { NodeServices } from "@effect/platform-node"
import { BaseCampaign, manifestOf } from "@sip/siprig/base-campaign"
import { layerOf } from "@sip/siprig/base-campaign-services"
import { CampaignResults, CampaignRuns, Jobs } from "@sip/store"
import { layerFromUrl } from "@sip/store/client"
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import { type ChildProcess, spawn } from "node:child_process"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { freeAddresses } from "./hosted-workspace.ts"

const PACK = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const CHECKOUT = path.resolve(PACK, "../..")

const binary = (variable: string, fallback: string): string => process.env[variable] ?? path.join(CHECKOUT, fallback)
const REPLAY = binary("REPLAY_BIN", "target/debug/pivot-replay")
const RUNNER = binary("B2BUA_RUNNER_BIN", "target/debug/b2bua-runner")
const PIVOT_SCHEMA = binary("PIVOT_SCHEMA_BIN", "target/release/pivot-schema")

const skipping = process.env["TOOLCHAIN_TEST_SKIP"] === "1"
for (
  const [variable, file] of [["REPLAY_BIN", REPLAY], ["B2BUA_RUNNER_BIN", RUNNER], ["PIVOT_SCHEMA_BIN", PIVOT_SCHEMA]] as const
) {
  if (!skipping && !fs.existsSync(file)) {
    throw new Error(`no binary at ${file}: build it, name one with ${variable}, or skip the binary-bound suites with TOOLCHAIN_TEST_SKIP=1`)
  }
}

const SCRATCH = await scratch("correlated_campaign_test")
const work = fs.mkdtempSync(path.join(os.tmpdir(), "correlated-campaign-"))

beforeAll(async () => {
  if (!served) return
  await fresh(SCRATCH)
  await on(SCRATCH, migrated)
})

afterAll(async () => {
  fs.rmSync(work, { recursive: true, force: true })
  if (served) await drop(SCRATCH)
})

/** The lane's name in the workspace. */
const LANE = "correlated"

/** The header each dial carries its cell's key in. */
const HEADER = "X-Cell-Token"

/** The reference campaign run once as the job it creates on the lane of `workspace`, under `name`: its exit code and the run the store holds of it. */
const campaign = (name: string, workspace: string) =>
  Effect.gen(function*() {
    const manifest = yield* manifestOf(PACK)
    const services = layerOf(layerFromUrl(urlFor(SCRATCH)), path.join(work, `sessions-${name}`), {
      env: "correlated-test",
      checkout: CHECKOUT,
      pack: { dir: PACK, manifest }
    })
    return yield* Effect.gen(function*() {
      const job = yield* (yield* Jobs.Service).create({ kind: "campaign", args: {}, createdBy: "correlated-test" })
      const code = yield* BaseCampaign.run({
        pack: PACK,
        workspace,
        lanes: LANE,
        out: path.join(work, `run-${name}`),
        runs: work,
        junit: undefined,
        job,
        env: "correlated-test",
        site: "http://127.0.0.1:5175",
        replay: REPLAY,
        runner: RUNNER,
        pivotSchema: PIVOT_SCHEMA,
        collection: undefined,
        setup: [],
        sources: undefined
      })
      const runs = yield* (yield* CampaignRuns.Service).read("reference", { limit: 1 })
      return { code, run: runs[0] }
    }).pipe(Effect.provide(services))
  }).pipe(Effect.provide(NodeServices.layer))

/**
 * The workspace `dir` holding the correlated standing lane at `ingress`, its
 * cells sharing the fixed `called`, `concurrency` at once, each keeping its
 * keys `windowMs` past its last step.
 */
const correlatedWorkspace = (dir: string, ingress: string, called: string, concurrency: number, windowMs: number): string => {
  fs.mkdirSync(path.join(dir, "lanes"), { recursive: true })
  fs.writeFileSync(
    path.join(dir, "lanes", `${LANE}.toml`),
    [
      `schema = "lane.v1"`,
      `description = "cells side by side on one fixed called address"`,
      `clock = "real"`,
      `[sip]`,
      `lifecycle = "standing"`,
      `up = "start the system under test by hand"`,
      `[[target.chain]]`,
      `name = "b2bua"`,
      `caller_side = "${ingress}"`,
      `called_side = "${ingress}"`,
      `media = false`,
      `call_id = "replaced"`,
      `[target.caller]`,
      `host = "127.0.0.1"`,
      `[target.called]`,
      `addresses = ["${called}"]`,
      `[backend]`,
      `mode = "none"`,
      `[backend.http_budget]`,
      `new_call_ms = 2000`,
      `follow_up_ms = 2000`,
      `transit_ms = 1`,
      `[pacing.campaign]`,
      `concurrency = ${concurrency}`,
      `starts_per_second = 20`,
      `timing_tolerance_ms = 250`,
      `[correlation]`,
      `strategy = "header"`,
      `name = "${HEADER}"`,
      `window_ms = ${windowMs}`,
      ``
    ].join("\n")
  )
  return dir
}

/** The line the runner prints once it takes SIP. */
const READY = "listening UDP"

/** The stand-in system, the B2BUA runner, started with `env` outside the rig; resolves once it takes SIP. */
const startSystem = (env: Readonly<Record<string, string>>): Promise<ChildProcess> => {
  const child = spawn(RUNNER, [], { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] })
  return new Promise<ChildProcess>((resolve, reject) => {
    const seen = (chunk: Buffer) => {
      if (chunk.toString().includes(READY)) resolve(child)
    }
    child.stdout!.on("data", seen)
    child.stderr!.on("data", seen)
    child.once("exit", (code) => reject(new Error(`the stand-in system exited ${code} before it took SIP`)))
  })
}

/** The text of a cell's endpoints' recordings. */
const recordedOf = (bundle: string): string =>
  fs.readdirSync(path.join(bundle, "recording")).map((file) => fs.readFileSync(path.join(bundle, "recording", file), "utf8")).join("\n")

type Span = readonly [number, number]

/**
 * The reference campaign under `name` on the correlated lane, `concurrency`
 * cells at once, each keeping its keys `windowMs`, against a stand-in system
 * started for it: both cases pass, every dial carrying its cell's key; the
 * `[wall start, settle]` of each call, in the order they started.
 */
const passesBoth = async (name: string, concurrency: number, windowMs: number): Promise<readonly [Span, Span]> => {
  const [ingress, called, metrics, admin] = await freeAddresses(["udp", "udp", "tcp", "tcp"])
  const system = await startSystem({
    B2BUA_MODE: "standalone",
    B2BUA_LISTEN: ingress!,
    B2BUA_ADVERTISE: ingress!,
    B2BUA_METRICS: metrics!,
    B2BUA_ADMIN: admin!,
    B2BUA_DEST: called!
  })
  try {
    const workspace = correlatedWorkspace(path.join(work, name), ingress!, called!, concurrency, windowMs)
    const { code, run } = await Effect.runPromise(campaign(name, workspace))
    expect(code).toBe(0)
    expect(run?.lanes.map((lane) => [lane.lane, lane.status])).toEqual([[LANE, "done"]])
    const results = run!.lanes[0]!.results
    expect(results.map((result) => [CampaignResults.caseNameOf(result.caseId).ref, result.passed])).toEqual([
      ["alice calls bob", true],
      ["bob is busy", true]
    ])
    const calls = results.map((result): Span => {
      expect(CampaignResults.statusOf(result)).toBe("pass")
      const bundle = path.join(run!.lanes[0]!.bundlePath, result.cell!)
      expect(recordedOf(bundle), "each dial carries its cell's key").toContain(`${HEADER}:`)
      const timing = JSON.parse(fs.readFileSync(path.join(bundle, "timing.json"), "utf8")) as Record<string, number>
      const started = timing["wall_started_at_ms"]!
      return [started, started + timing["settled_at_ms"]!]
    })
    const [first, second] = [...calls].sort((a, b) => a[0] - b[0])
    return [first!, second!]
  } finally {
    system.kill("SIGTERM")
  }
}

/** The window of the lane running one cell at a time: long beside a call's setup. */
const LONG_WINDOW_MS = 2000

describe.skipIf(!served || skipping)("the reference campaign on a lane stating a correlation", () => {
  it("passes both cases side by side on one fixed called address, each dial carrying its cell's key", async () => {
    const [[firstStart, firstSettled], [secondStart, secondSettled]] = await passesBoth("side-by-side", 2, 300)
    expect(firstStart < secondSettled && secondStart < firstSettled, "the two calls were up at once").toBe(true)
  })

  it("gives a cell's slot back the instant its call settled, one cell at a time, the next starting within its window", async () => {
    const [[, firstSettled], [secondStart]] = await passesBoth("in-turn", 1, LONG_WINDOW_MS)
    expect(secondStart, "the next cell waits for the first's call to settle").toBeGreaterThanOrEqual(firstSettled)
    expect(secondStart - firstSettled, "the next cell starts long before the first's window passed").toBeLessThan(LONG_WINDOW_MS / 2)
  })
})
