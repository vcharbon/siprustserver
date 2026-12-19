/**
 * Each route family of the site over the fixture pack and a store answering
 * only what a test states: what a route answers is read off the pack's lanes,
 * commands, id forms, campaigns, roster and site text, and off the store's
 * rows, never a deployment's own.
 */
import type { Attachments, Jobs, Model } from "@sip/store"
import { Effect } from "effect"
import { HttpBody, type HttpClient } from "effect/unstable/http"
import { ConnectionError, SqlError } from "effect/unstable/sql/SqlError"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import type { CampaignRuns } from "../src/campaign-runs.ts"
import { PACK, values } from "./fixture-pack.ts"
import { ask, get } from "./server.ts"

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

/** `body` posted as JSON to `url`. */
const postJson = (url: string, body: unknown) => (client: HttpClient.HttpClient) =>
  client.post(url, { body: HttpBody.jsonUnsafe(body) })

describe("the catalog routes", () => {
  it("list the pack's lanes in its order, a simulated lane never exclusive", async () => {
    const answer = await get(values(), {}, "/api/lanes")
    expect(answer.status).toBe(200)
    const { lanes } = answer.json as { lanes: ReadonlyArray<{ lane: string; exclusive: boolean }> }
    expect(lanes.map((one) => one.lane)).toEqual(["sim", "hosted", "dark"])
    expect(lanes[0]!.exclusive).toBe(false)
  })

  it("state the site's name in its config, the rig's then the pack's title, as /llms.txt names it", async () => {
    const answer = await get(values(), {}, "/api/config")
    expect(answer.status).toBe(200)
    const { name } = answer.json as { name: string }
    expect(name).toBe("siprig · Fixture Pack")
    const map = await get(values(), { campaignRuns: { captures: Effect.succeed([]) } }, "/llms.txt")
    expect(map.body.split("\n")[0]).toBe(`# ${name}`)
  })
})

describe("the triage routes", () => {
  it("refuse a capture nothing holds, naming the pack's capture id form", async () => {
    const answer = await get(
      values(),
      { runs: { standing: () => Effect.succeed(null) }, cuts: { standing: () => Effect.succeed(null) } },
      "/api/triage/nothing-here.pcap"
    )
    expect(answer.status).toBe(404)
    expect(answer.json).toMatchObject({ id: "nothing-here.pcap", accepted: PACK.triage.forms.capture })
  })

  it("state the line a capture's failed extraction left, as the deployment's extraction reads it", async () => {
    const corpus = scratch()
    fs.mkdirSync(path.join(corpus, "broken.pcap"))
    fs.writeFileSync(path.join(corpus, "broken.pcap", "extraction-failure.txt"), "sipflow failed: truncated record")
    fs.mkdirSync(path.join(corpus, "whole.pcap"))
    const nothingStanding = { runs: { standing: () => Effect.succeed(null) }, cuts: { standing: () => Effect.succeed(null) } }
    const study = async (capture: string) => {
      const answer = await get(values({ corpus }), nothingStanding, `/api/triage/${capture}`)
      expect(answer.status).toBe(200)
      return (answer.json as { extractionFailure?: string }).extractionFailure
    }
    expect(await study("broken.pcap")).toBe("sipflow failed: truncated record")
    expect(await study("whole.pcap")).toBeUndefined()
  })
})

describe("the delta sheet", () => {
  it("reads the queue of the lane asked, and says why where the store does not answer", async () => {
    const asked: Array<string> = []
    const answer = await get(
      values(),
      {
        calls: {
          queue: (lane) =>
            Effect.sync(() => asked.push(lane)).pipe(
              Effect.andThen(Effect.fail(new SqlError({ reason: new ConnectionError({ cause: new Error("gone"), message: "store down" }) })))
            )
        }
      },
      "/api/deltas?lane=hosted"
    )
    expect(answer.status).toBe(200)
    expect(asked).toEqual(["hosted"])
    expect(answer.json).toMatchObject({ available: false, lane: "hosted" })
    expect((answer.json as { detail: string }).detail).toContain("store down")
  })
})

describe("the capture drop", () => {
  it("runs the source command over the saved file, its launch then read as a job of the pack's job command", async () => {
    const dir = scratch()
    const config = values({
      uploads: path.join(dir, "uploads"),
      ingest: { command: "sh", args: ["-c", "echo 'job 9: ingest launched'", "source"], cwd: dir }
    })
    const form = new FormData()
    form.append("file", new Blob([new Uint8Array([0xd4, 0xc3, 0xb2, 0xa1])]), "sample.pcap")
    const answer = await ask(config, {}, (client) =>
      client.post("/api/captures", { body: HttpBody.formData(form) }).pipe(
        Effect.andThen(client.get("/api/captures/sample/ingest"))
      ))
    expect(answer.status).toBe(200)
    expect(fs.existsSync(path.join(dir, "uploads", "sample.pcap"))).toBe(true)
    expect(answer.json).toMatchObject({ last: { exit: 0 }, detail: "launched as a job: `rig job list`" })
  })
})

describe("the rules page", () => {
  it("lists the pack's roster and names the pack's command where no standing run carries per-rule counts", async () => {
    const answer = await get(
      values(),
      {
        runs: { lanes: Effect.succeed([]) },
        ruleHits: {
          standingTotals: () => Effect.succeed([]),
          standingCoverage: () => Effect.succeed({ runs: 2, measured: 0 })
        }
      },
      "/api/rules"
    )
    expect(answer.status).toBe(200)
    const view = answer.json as { detail: string; rows: ReadonlyArray<{ id: string; standing: string }> }
    expect(view.detail).toBe("no standing run carries per-rule counts — run `rig rule-hits`")
    expect(view.rows).toMatchObject([{ id: "late-ack", standing: "unexercised" }])
  })
})

describe("the request builder", () => {
  it("refuses a preview while the cut store holds no cut, naming the pack's cut command", async () => {
    const answer = await ask(
      values(),
      { cuts: { standingPrep: Effect.succeed(null) } },
      postJson("/api/requests/preview", { lanes: ["hosted"], selection: { kind: "captures", captures: ["a.pcap"] } })
    )
    expect(answer.status).toBe(400)
    expect(answer.json).toMatchObject({ detail: "the cut store holds no cut — run `rig cut` first" })
  })
})

/** Job `id`, running on `hosted` under no process the host can see. */
const runningJob = (id: number): Jobs.Row => ({
  id,
  kind: "replay",
  requestId: null,
  lane: "hosted",
  args: {},
  status: "running",
  createdAt: "2026-09-20T10:00:00.000Z",
  createdBy: "test",
  pid: null,
  startedAt: "2026-09-20T10:00:01.000Z",
  finishedAt: null,
  exit: null,
  logPath: null,
  waitingOn: null,
  sweepId: null,
  batchAt: null,
  batches: null,
  stopRequestedAt: null,
  stopGrace: null,
  restartOf: null,
  planned: null
})

const PROGRESS: Jobs.Progress = {
  total: 1,
  landed: 0,
  pending: 1,
  goneRefused: 0,
  goneMissing: 0,
  passed: 0,
  failed: 0,
  skipped: 0,
  runs: 0,
  openRuns: 0
}

describe("the job console", () => {
  it("refuses to stop a running job whose process is gone, naming the pack's job command that closes it", async () => {
    const answer = await ask(
      values(),
      { jobs: { show: (id) => Effect.succeed(id === 3 ? { job: runningJob(3), progress: PROGRESS } : null) } },
      postJson("/api/jobs/3/stop", {})
    )
    expect(answer.status).toBe(400)
    expect(answer.json).toMatchObject({ detail: "job 3's process is gone — `rig job reap` closes it" })
  })

  it("answers a job the store holds no row of as missing", async () => {
    const answer = await get(values(), { jobs: { show: () => Effect.succeed(null) } }, "/api/jobs/4")
    expect(answer.status).toBe(404)
    expect(answer.json).toMatchObject({ id: "job 4" })
  })
})

describe("the source list", () => {
  it("asks the store for the page the query states, beside the roots a source may lie under", async () => {
    const asked: Array<unknown> = []
    const answer = await get(
      values(),
      {
        sources: {
          list: (query) =>
            Effect.sync(() => {
              asked.push(query)
              return { rows: [], total: 0 }
            })
        }
      },
      "/api/sources?stale=1&q=sample&limit=5&offset=10"
    )
    expect(answer.status).toBe(200)
    expect(asked).toMatchObject([{ stale: true, q: "sample", limit: 5, offset: 10 }])
    expect((answer.json as { roots: ReadonlyArray<string> }).roots).toContain("/nowhere/pcaps")
  })
})

describe("the pcaps page", () => {
  it("states how a capture replay fits each of the pack's lanes: none where a lane has no routing path", async () => {
    const answer = await get(values(), {}, "/api/pcaps")
    expect(answer.status).toBe(200)
    const { lanes } = answer.json as { lanes: ReadonlyArray<{ lane: string; fit: string }> }
    expect(lanes.map((one) => one.lane)).toEqual(["sim", "hosted", "dark"])
    expect(lanes.find((one) => one.lane === "dark")!.fit).toBe("none")
    expect(lanes.find((one) => one.lane === "hosted")!.fit).not.toBe("none")
  })
})

describe("the reports", () => {
  it("refuse a compare that names one side as the caller's error, saying which side is missing", async () => {
    const answer = await get(values(), {}, "/api/compare?a=run1")
    expect(answer.status).toBe(400)
    expect(answer.json).toMatchObject({ reason: "name both sides: a=<selector>&b=<selector> (b is missing)" })
  })
})

describe("the attachment routes", () => {
  it("list a job's attachments off the store, and refuse a query naming two holders with the forms it takes", async () => {
    const asked: Array<Attachments.Holder> = []
    const members = {
      attachments: {
        of: (holder: Attachments.Holder) => Effect.sync(() => (asked.push(holder), []))
      }
    }
    const listed = await get(values(), members, "/api/attachments?job=7")
    expect(listed.status).toBe(200)
    expect(asked).toEqual([{ scope: "job", jobId: 7 }])
    const refused = await get(values(), members, "/api/attachments?job=7&batch=3")
    expect(refused.status).toBe(404)
    expect((refused.json as { accepted: string }).accepted).toContain("batch=<id>")
    expect(asked).toHaveLength(1)
  })
})

describe("the campaign list", () => {
  it("lists the pack's defined campaigns by title and the stored ones whose bundles are here, sorted", async () => {
    const sessions = scratch()
    fs.mkdirSync(path.join(sessions, "kept"))
    const answer = await get(
      values({ sessions }),
      { campaignRuns: { captures: Effect.succeed(["kept", "elsewhere"]) } },
      "/api/campaign",
      sessions
    )
    expect(answer.status).toBe(200)
    expect(answer.json).toEqual([{ capture: "kept", title: null }, { capture: "smoke", title: "Smoke run" }])
  })
})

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

  it("reads the runs of the environment the campaign page reads, and says where a bundle is not on disk", async () => {
    const sessions = scratch()
    fs.mkdirSync(path.join(sessions, "smoke", "run21", "alice-calls-bob"), { recursive: true })
    const here = [
      campaignRun(6, "2026-11-30T09:00:00.000Z", [
        { lane: "hosted", runId: 21, results: [resultOf("alice-calls-bob", [])] },
        { lane: "sim", runId: 20, results: [resultOf("alice-calls-bob", [])] }
      ])
    ]
    const there = [
      campaignRun(7, "2026-11-30T10:00:00.000Z", [{ lane: "hosted", runId: 30, results: [resultOf("alice-calls-bob", [])] }])
    ]
    const asked: Array<string | undefined> = []
    const answer = await get(
      values({ sessions }),
      {
        campaignRuns: {
          captures: Effect.succeed(["smoke"]),
          envs: () => Effect.succeed(["here", "there"]),
          ...replayStore((_capture, env) => (env === "here" ? here : there), () => [...here, ...there], asked)
        }
      },
      "/api/campaign-replays?case=alice-calls-bob",
      sessions
    )
    const { replays } = answer.json as { replays: ReadonlyArray<{ run: number; lane: string; problem?: string }> }
    expect(new Set(asked)).toEqual(new Set(["here"]))
    expect(replays.map((one) => [one.run, one.lane, one.problem])).toEqual([
      [6, "hosted", undefined],
      [6, "sim", "bundle not on disk"]
    ])
  })

  it("orders the replays of every campaign newest first", async () => {
    const sessions = scratch()
    for (const capture of ["smoke", "kept"]) fs.mkdirSync(path.join(sessions, capture), { recursive: true })
    const byCampaign: Record<string, ReadonlyArray<ReturnType<typeof campaignRun>>> = {
      smoke: [campaignRun(2, "2026-11-29T08:00:00.000Z", [{ lane: "sim", runId: 3, results: [resultOf("alice-calls-bob", [])] }])],
      kept: [campaignRun(1, "2026-11-30T08:00:00.000Z", [{ lane: "sim", runId: 4, results: [resultOf("alice-calls-bob", [])] }], "kept")]
    }
    const answer = await get(
      values({ sessions }),
      {
        campaignRuns: {
          captures: Effect.succeed(["smoke", "kept"]),
          envs: () => Effect.succeed([]),
          ...replayStore((capture) => byCampaign[capture] ?? [])
        }
      },
      "/api/campaign-replays?case=alice-calls-bob",
      sessions
    )
    const { replays } = answer.json as { replays: ReadonlyArray<{ campaign: string }> }
    expect(replays.map((one) => one.campaign)).toEqual(["kept", "smoke"])
  })

  it("names a run bundle's directory with its links resolved, as the replays name the cell", async () => {
    const sessions = scratch()
    const cell = path.join(sessions, "smoke", "aside", "run12", "alice-calls-bob")
    fs.mkdirSync(cell, { recursive: true })
    fs.writeFileSync(path.join(cell, "pivot.json"), JSON.stringify({ case: { id: "alice-calls-bob" } }))
    const linked = scratch()
    fs.symlinkSync(cell, path.join(linked, "alice-calls-bob-hosted"))
    const config = { ...values({ sessions }), runRoots: [{ id: "replays", label: "Replays", path: linked }] }
    const runs = [campaignRun(4, "2026-11-30T08:00:00.000Z", [{ lane: "hosted", runId: 12, results: [resultOf("alice-calls-bob", [])] }])]
    const members = {
      campaignRuns: {
        captures: Effect.succeed(["smoke"]),
        envs: () => Effect.succeed([]),
        ...replayStore(() => runs)
      }
    }
    const run = await get(config, members, "/api/runs/replays~alice-calls-bob-hosted", sessions)
    const replays = await get(config, members, "/api/campaign-replays?case=alice-calls-bob", sessions)
    const bundle = (run.json as { bundle: string }).bundle
    expect(bundle).toBe(fs.realpathSync(cell))
    expect((replays.json as { replays: ReadonlyArray<{ dir: string }> }).replays[0]?.dir).toBe(bundle)
  })

  it("answers none for a case no run replayed", async () => {
    const answer = await get(
      values(),
      { campaignRuns: { captures: Effect.succeed([]) } },
      "/api/campaign-replays?case=nobody"
    )
    expect(answer.status).toBe(200)
    expect(answer.json).toEqual({ caseKey: "nobody", replays: [] })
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

/** The standing run of `cap.pcap` on `hosted`: two calls, one failed. */
const STANDING: Model.Standing = {
  capture: "cap.pcap",
  lane: "hosted",
  runId: 5,
  status: "done",
  prepId: 1,
  bundlePath: "/nowhere/run5",
  finishedAt: "2026-10-27T08:42:57.000Z",
  cases: 2,
  failed: 1,
  skipped: 0,
  caseIds: [],
  failedSteps: [],
  skipReasons: [],
  caseResults: [
    { caseId: "cap.pcap-k1", passed: false, failedStep: "s4", skipped: null },
    { caseId: "cap.pcap-k2", passed: true, failedStep: null, skipped: null }
  ],
  rfcGating: 0,
  deltas: { cases: 0, accepted: 0, knownBug: 0, unlisted: 0, unknown: 0, compared: 0, unreferenced: 0, records: 0 },
  lastOkRunId: null,
  lastOkBundlePath: null,
  caseRuns: []
}

describe("the page overviews", () => {
  it("route a capture's study to its failed calls, per lane of the pack holding a standing run", async () => {
    const answer = await ask(
      values(),
      { runs: { standing: (capture, lane) => Effect.succeed(capture === "cap.pcap" && lane === "hosted" ? STANDING : null) } },
      (client) =>
        client.get(`/api/links?url=${encodeURIComponent("/triage/cap.pcap")}`, { headers: { accept: "application/json" } })
    )
    expect(answer.status).toBe(200)
    const overview = answer.json as { sections: ReadonlyArray<{ heading: string; links: ReadonlyArray<{ label: string }> }> }
    const lanes = overview.sections.filter((one) => one.heading !== "Site")
    expect(lanes.map((one) => one.heading)).toEqual(["hosted · run 5: 1 of 2 calls failed"])
    expect(lanes[0]!.links.map((one) => one.label)).toEqual(["cap.pcap-k1 (failed at s4)"])
  })
})

describe("the site map", () => {
  it("names the site by the rig and the pack's title, and each lane with its SUT as the pack states it", async () => {
    const answer = await get(values(), { campaignRuns: { captures: Effect.succeed([]) } }, "/llms.txt")
    expect(answer.status).toBe(200)
    expect(answer.body.split("\n")[0]).toBe("# siprig · Fixture Pack")
    expect(answer.body).toContain(`- sim: ${PACK.simulatedSut}`)
    expect(answer.body).toContain("- hosted: a B2BUA on a test bench")
  })
})
