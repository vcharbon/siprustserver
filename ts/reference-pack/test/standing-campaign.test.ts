/**
 * The reference campaign on a standing lane: a system the rig neither starts
 * nor stops, at addresses the lane states. The stand-in system is the
 * upstream B2BUA runner, started by the test outside the rig, routing every
 * call to the called party's fixed address by its own configuration
 * (`B2BUA_DEST`); the lane names no `b2bua-runner` part and no record file,
 * and a part and a collector of the workspace's own read the system's log.
 *
 * With the system up, the base's campaign run passes both cases and exits 0:
 * each cell is verified by what its endpoints saw, its `cleanup` and
 * `call-records` lines `not-checked` for the reasons the lane states
 * (`[not_checked]`: the rig reads no gauge and no call record of the system),
 * and the workspace's collector's attachment of
 * the system's log; no dial carries `X-Api-Call`. With nothing at the lane's
 * ingress, the run exits 2 at once, each cell refused naming the address and
 * how to bring the system up, no call placed.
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

const SCRATCH = await scratch("standing_campaign_test")
const work = fs.mkdtempSync(path.join(os.tmpdir(), "standing-campaign-"))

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
const LANE = "standing"

/** Why the lane does not check call records, as it states it. */
const NO_RECORDS = "the rig reads no call record of this system"

/** Why the lane does not check the cleanup, as it states it. */
const NO_GAUGES = "the rig reads no gauge of this system"

/** What the lane says brings its system up. */
const UP = "start the system under test by hand"

/** The reference campaign run once as the job it creates on the lane of `workspace`, under `name`: its exit code and the run the store holds of it. */
const campaign = (name: string, workspace: string) =>
  Effect.gen(function*() {
    const manifest = yield* manifestOf(PACK)
    const services = layerOf(layerFromUrl(urlFor(SCRATCH)), path.join(work, `sessions-${name}`), {
      env: "standing-test",
      checkout: CHECKOUT,
      pack: { dir: PACK, manifest }
    })
    return yield* Effect.gen(function*() {
      const job = yield* (yield* Jobs.Service).create({ kind: "campaign", args: {}, createdBy: "standing-test" })
      const code = yield* BaseCampaign.run({
        pack: PACK,
        workspace,
        lanes: LANE,
        out: path.join(work, `run-${name}`),
        runs: work,
        junit: undefined,
        job,
        env: "standing-test",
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
 * The workspace's collector of the system's log: at `collect`, it copies the
 * file its `system-log` part names into the batch's output and attaches it
 * to each cell.
 */
const SYSTEM_LOG = [
  `#!/usr/bin/env node`,
  `const fs = require("node:fs")`,
  `const path = require("node:path")`,
  `if (process.env.SIPRIG_STEP === "collect") {`,
  `  const context = JSON.parse(fs.readFileSync(process.env.SIPRIG_CONTEXT, "utf8"))`,
  `  const text = fs.readFileSync(context.lane.parts["system-log"].value.file, "utf8")`,
  `  for (const cell of context.cells) {`,
  `    fs.writeFileSync(path.join(process.env.SIPRIG_OUT, cell.id + ".log"), text)`,
  `    console.log(JSON.stringify({ attachment: { kind: "log", title: "the system's log", file: cell.id + ".log" }, cell: cell.id }))`,
  `  }`,
  `}`,
  ``
].join("\n")

/**
 * The workspace `dir` holding the standing lane at `ingress`, its called
 * party at the fixed `called`, naming no part but `system-log`, whose file is
 * `log`, and the collector of the workspace's own reading it.
 */
const standingWorkspace = (dir: string, ingress: string, called: string, log: string): string => {
  const write = (file: string, text: string, mode = 0o644) => {
    fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true })
    fs.writeFileSync(path.join(dir, file), text, { mode })
  }
  write(
    `lanes/${LANE}.toml`,
    [
      `schema = "lane.v1"`,
      `description = "a system started outside the rig"`,
      `clock = "real"`,
      `[sip]`,
      `lifecycle = "standing"`,
      `up = "${UP}"`,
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
      `concurrency = 1`,
      `starts_per_second = 5`,
      `timing_tolerance_ms = 250`,
      `[not_checked]`,
      `call-records = "${NO_RECORDS}"`,
      `cleanup = "${NO_GAUGES}"`,
      `[parts]`,
      `system-log = "${LANE}"`,
      ``
    ].join("\n")
  )
  write(
    "parts/system-log.schema.json",
    JSON.stringify({
      type: "object",
      "x-siprig": {},
      properties: { file: { type: "string", minLength: 1 } },
      required: ["file"],
      additionalProperties: false
    })
  )
  write(`targets/system-log/${LANE}.toml`, `file = "${log}"\n`)
  write(
    "collectors/system-log/collector.toml",
    [`schema = "collector.v1"`, `name = "system-log"`, `scope = "batch"`, `needs = ["system-log"]`, `informative = true`, `[run]`, `collect = "./run"`, ``]
      .join("\n")
  )
  write("collectors/system-log/run", SYSTEM_LOG, 0o755)
  return dir
}

/** The line the runner prints once it takes SIP. */
const READY = "listening UDP"

/** The stand-in system, the B2BUA runner, started with `env` outside the rig, its output appended to `log`; resolves once it takes SIP. */
const startSystem = (env: Readonly<Record<string, string>>, log: string): Promise<ChildProcess> => {
  const child = spawn(RUNNER, [], { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] })
  const sink = fs.createWriteStream(log, { flags: "a" })
  return new Promise<ChildProcess>((resolve, reject) => {
    const seen = (chunk: Buffer) => {
      sink.write(chunk)
      if (chunk.toString().includes(READY)) resolve(child)
    }
    child.stdout!.on("data", seen)
    child.stderr!.on("data", seen)
    child.once("exit", (code) => reject(new Error(`the stand-in system exited ${code} before it took SIP`)))
  })
}

/** The text of every file of a cell's bundle the dials are recorded in: its run-config and its endpoints' recordings. */
const dialsOf = (bundle: string): string => {
  const recorded = fs.readdirSync(path.join(bundle, "recording")).map((file) => path.join(bundle, "recording", file))
  return [path.join(bundle, "run-config.json"), ...recorded].map((file) => fs.readFileSync(file, "utf8")).join("\n")
}

/** The JSON lines of `file`. */
const linesOf = (file: string): ReadonlyArray<Record<string, unknown>> =>
  fs.readFileSync(file, "utf8").split("\n").filter((line) => line !== "").map((line) => JSON.parse(line) as Record<string, unknown>)

describe.skipIf(!served || skipping)("the reference campaign on a standing lane", () => {
  it("passes both cases on a system started outside the rig, verified by what the endpoints saw, its log collected by the workspace", async () => {
    const [ingress, called, metrics, admin] = await freeAddresses(["udp", "udp", "tcp", "tcp"])
    const log = path.join(work, "system.log")
    const system = await startSystem({
      B2BUA_MODE: "standalone",
      B2BUA_LISTEN: ingress!,
      B2BUA_ADVERTISE: ingress!,
      B2BUA_METRICS: metrics!,
      B2BUA_ADMIN: admin!,
      B2BUA_DEST: called!
    }, log)
    try {
      const { code, run } = await Effect.runPromise(campaign("up", standingWorkspace(path.join(work, "up"), ingress!, called!, log)))
      expect(code).toBe(0)
      expect(run?.lanes.map((lane) => [lane.lane, lane.status])).toEqual([[LANE, "done"]])
      const results = run!.lanes[0]!.results
      expect(results.map((result) => [CampaignResults.caseNameOf(result.caseId).ref, result.passed])).toEqual([
        ["alice calls bob", true],
        ["bob is busy", true]
      ])
      for (const result of results) {
        expect(CampaignResults.statusOf(result)).toBe("pass")
        const answered = Object.fromEntries(result.verifications.map((line) => [line.name, line]))
        expect(answered["call"]?.answer).toBe("pass")
        expect([answered["cleanup"]?.answer, answered["cleanup"]?.message]).toEqual(["not-checked", NO_GAUGES])
        expect([answered["call-records"]?.answer, answered["call-records"]?.message]).toEqual(["not-checked", NO_RECORDS])
        const bundle = path.join(run!.lanes[0]!.bundlePath, result.cell!)
        const dials = dialsOf(bundle)
        expect(dials).toContain("INVITE sip:")
        expect(dials, "the system routes each call itself: no dial is pinned").not.toContain("X-Api-Call")
        const attached = linesOf(path.join(bundle, "attachments.jsonl")).filter((line) => line["source"] === "system-log")
        expect(attached.map((line) => line["kind"])).toEqual(["log"])
        expect(fs.readFileSync(path.join(bundle, String(attached[0]!["file"])), "utf8"), "the system's own log").toContain(READY)
      }
      expect(system.exitCode, "the rig left the system as it found it").toBeNull()
    } finally {
      system.kill("SIGTERM")
    }
  })

  it("refuses every cell at once, naming the address and how to bring the system up, where nothing takes SIP at the lane's ingress", async () => {
    const [ingress, called] = await freeAddresses(["udp", "udp"])
    const { code, run } = await Effect.runPromise(
      campaign("down", standingWorkspace(path.join(work, "down"), ingress!, called!, path.join(work, "down.log")))
    )
    expect(code).toBe(2)
    const results = run!.lanes[0]!.results
    expect(results.map((result) => CampaignResults.caseNameOf(result.caseId).ref)).toEqual(["alice calls bob", "bob is busy"])
    for (const result of results) {
      expect([result.passed, result.errorKind, result.cell, result.verifications], "no cell ran: no call was placed").toEqual([
        false,
        "refused",
        null,
        []
      ])
      expect(result.errorDetail).toContain(
        `${LANE}: nothing takes SIP at ${ingress}: its system is standing, and the rig starts none — ${UP}`
      )
    }
  })
})
