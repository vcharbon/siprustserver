/**
 * Each route family of the site over the fixture pack and a store answering
 * only what a test states: what a route answers is read off the pack's lanes,
 * commands, id forms, campaigns, roster and site text, and off the store's
 * rows, never a deployment's own.
 */
import { Effect } from "effect"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import type { CampaignRuns } from "../src/campaign-runs.ts"
import { values } from "./fixture-pack.ts"
import { get } from "./server.ts"

const dirs: Array<string> = []
afterAll(() => {
  for (const dir of dirs) fs.rmSync(dir, { recursive: true, force: true })
})

/** A fresh directory, removed once the file's tests end. */
const scratch = (): string => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "site-routes-"))
  dirs.push(dir)
  return dir
}




/** A result of the case `alice-calls-bob` written as the cell `cell`, its lines `lines`. */
const resultOf = (cell: string | null, lines: ReadonlyArray<{ name: string; message: string }>) => ({
  caseId: "alice calls bob []",
  cell,
  log: null,
  passed: true,
  skipped: null,
  verdict: "ok",
  errorKind: null,
  errorRule: null,
  errorDetail: null,
  checks: [],
  verifications: lines.map((line) => ({ ...line, source: "replay", answer: "pass" as const, informative: true }))
})

/** Campaign run `id` of `capture`, its lane runs `lanes`, each its own and its case results. */
const campaignRun = (
  id: number,
  startedAt: string,
  lanes: ReadonlyArray<{ lane: string; runId: number; results: ReadonlyArray<ReturnType<typeof resultOf>> }>,
  capture = "smoke"
) => ({
  id,
  capture,
  env: null,
  branch: null,
  seed: null,
  dir: `/nowhere/smoke/${id}`,
  scope: null,
  selection: null,
  startedAt,
  finishedAt: null,
  labels: [],
  about: {},
  lanes: lanes.map((lane) => ({
    ...lane,
    status: "done",
    detail: null,
    bundlePath: `/nowhere/sessions/${capture}/run${lane.runId}`,
    components: []
  }))
})

type StoredRun = ReturnType<typeof campaignRun>

/**
 * The campaign store's reads the replays make: the full runs `fullOf` lists
 * for a campaign and environment as headers, no partial run, and the runs
 * an id read names among `everyOf`'s; `asked` gets each header read's
 * environment.
 */
const replayStore = (
  fullOf: (capture: string, env: string | undefined) => ReadonlyArray<StoredRun>,
  everyOf: (capture: string) => ReadonlyArray<StoredRun> = (capture) => fullOf(capture, undefined),
  asked: Array<string | undefined> = []
) => ({
  headers: (capture: string, options: CampaignRuns.HeaderOptions) => {
    const env = "env" in options ? options.env : undefined
    asked.push(env)
    const runs = "partial" in options && options.partial === true ? [] : fullOf(capture, env)
    return Effect.succeed(runs.map((run) => ({ ...run, target: {}, lanes: run.lanes.map((lane) => ({ ...lane, results: lane.results.length })) })))
  },
  read: (capture: string, options: CampaignRuns.ReadOptions) =>
    Effect.succeed(everyOf(capture).filter((run) => "ids" in options && options.ids !== undefined && options.ids.includes(run.id)))
})

describe("a case's replays", () => {
  it("lists each cell of the case the campaign runs hold, newest first, with its lines and its bundle's media as written", async () => {
    const sessions = scratch()
    const media = { mode: "shape", audio: "synthetic", figures: { legs: [], streams: [] } }
    fs.mkdirSync(path.join(sessions, "smoke", "aside", "run12", "alice-calls-bob"), { recursive: true })
    fs.writeFileSync(path.join(sessions, "smoke", "aside", "run12", "alice-calls-bob", "media.json"), JSON.stringify(media))
    fs.writeFileSync(
      path.join(sessions, "smoke", "aside", "run12", "alice-calls-bob", "pivot.json"),
      JSON.stringify({ case: { id: "alice-calls-bob" }, media: { streams: [{ leg: "A", sender: "peer" }] } })
    )
    fs.mkdirSync(path.join(sessions, "smoke", "run11", "alice-calls-bob"), { recursive: true })
    fs.writeFileSync(path.join(sessions, "smoke", "run11", "alice-calls-bob", "media.json"), "{ not json")
    const runs = [
      campaignRun(4, "2026-11-30T08:00:00.000Z", [
        { lane: "sim", runId: 11, results: [resultOf("alice-calls-bob", [{ name: "planes", message: "signalling" }])] },
        { lane: "hosted", runId: 12, results: [resultOf("alice-calls-bob", [{ name: "media", message: "1 stream(s) judged" }])] }
      ]),
      campaignRun(3, "2026-11-29T08:00:00.000Z", [
        { lane: "sim", runId: 9, results: [resultOf("alice-calls-bob-who-is-busy", []), resultOf(null, [])] }
      ])
    ]
    const answer = await get(
      values({ sessions }),
      {
        campaignRuns: {
          captures: Effect.succeed(["smoke", "elsewhere"]),
          envs: () => Effect.succeed([]),
          ...replayStore(() => runs)
        }
      },
      "/api/campaign-replays?case=alice-calls-bob",
      sessions
    )
    expect(answer.status).toBe(200)
    const { replays } = answer.json as {
      replays: ReadonlyArray<{ run: number; lane: string; session: string; dir: string; media: unknown; pivotMedia: unknown; problem?: string; lines: ReadonlyArray<{ name: string }> }>
    }
    expect(replays.map((one) => [one.run, one.lane, one.session])).toEqual([[4, "hosted", "run12"], [4, "sim", "run11"]])
    expect(replays[0]?.dir).toBe(path.join(sessions, "smoke", "aside", "run12", "alice-calls-bob"))
    expect(replays[0]?.media).toEqual(media)
    expect(replays[0]?.pivotMedia).toEqual({ streams: [{ leg: "A", sender: "peer" }] })
    expect(replays[0]?.lines.map((line) => line.name)).toEqual(["media"])
    expect(replays[1]).toMatchObject({ media: null, pivotMedia: null })
    expect(replays[1]?.problem).toMatch(/^media\.json: /)
  })
})

describe("a run's and a cell's media report", () => {
  const report = { mode: "shape", audio: "synthetic", figures: { legs: [], streams: [{ stream: 0, from_leg: "A" }] } }

  /** A session tree holding `smoke`'s run 12, a bundle per case: one with a report, one with none, one whose report does not read. */
  const bundles = () => {
    const sessions = scratch()
    const run = path.join(sessions, "smoke", "run12")
    const bundle = (name: string, media: string | undefined) => {
      fs.mkdirSync(path.join(run, name), { recursive: true })
      fs.writeFileSync(path.join(run, name, "pivot.json"), JSON.stringify({ case: { id: name }, media: { streams: [] } }))
      if (media !== undefined) fs.writeFileSync(path.join(run, name, "media.json"), media)
    }
    bundle("with-media", JSON.stringify(report))
    bundle("signalling-only", undefined)
    bundle("torn-media", "{ not json")
    const linked = scratch()
    for (const name of ["with-media", "signalling-only", "torn-media"]) fs.symlinkSync(path.join(run, name), path.join(linked, name))
    return { sessions, linked }
  }

  it("carries the cell's media.json beside its document, none where the bundle holds none, and why where it does not read", async () => {
    const { sessions } = bundles()
    const cell = (name: string) => get(values({ sessions }), {}, `/api/triage/smoke/cells/run12/${name}`)
    const media = await cell("with-media")
    expect(media.status).toBe(200)
    expect(media.json).toMatchObject({ media: report, pivot: { media: { streams: [] } } })
    expect(media.json).not.toHaveProperty("mediaProblem")
    const none = await cell("signalling-only")
    expect(none.status).toBe(200)
    expect(none.json).not.toHaveProperty("media")
    expect(none.json).not.toHaveProperty("mediaProblem")
    const torn = await cell("torn-media")
    expect(torn.json).not.toHaveProperty("media")
    expect((torn.json as { mediaProblem?: string }).mediaProblem).toMatch(/^media\.json: /)
  })

  it("carries a run bundle's media.json the same way", async () => {
    const { linked } = bundles()
    const config = { ...values(), runRoots: [{ id: "replays", label: "Replays", path: linked }] }
    const run = (name: string) => get(config, {}, `/api/runs/replays~${name}`)
    expect((await run("with-media")).json).toMatchObject({ media: report })
    const none = (await run("signalling-only")).json
    expect(none).not.toHaveProperty("media")
    expect(none).not.toHaveProperty("mediaProblem")
    const torn = (await run("torn-media")).json
    expect(torn).not.toHaveProperty("media")
    expect((torn as { mediaProblem?: string }).mediaProblem).toMatch(/^media\.json: /)
  })
})

