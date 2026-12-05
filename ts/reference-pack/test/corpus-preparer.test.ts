/**
 * A preparer of the rig path on a capture replay (`@sip/rig` `Preparer`,
 * `PreparerRun`; `@sip/siprig` `base-preparations.ts`): the pack's committed
 * capture ingested and cut in a fresh workspace holding the pack's reference
 * lane, managed, and a preparer of the workspace's own, `stamp`, wired on it
 * by the `b2bua-runner` part it needs, then `siprig-replay --lane reference`
 * run over it.
 *
 * The preparer reads the batch's cells and each one's case directory from
 * its context. It writes `B2BUA_CDR_FILE` for the runner, a file beside its
 * own output, where the runner then appends the call's record over the one
 * its lane's `cdr-file` part names, and, for each cell, a partial overlay naming the cell's case
 * on the dial of each of its calls, `X-Prepared-Case`, which the runner's
 * capture holds, and its param `tag` on that dial as `X-Prepared-Tag`: the
 * manifest's `stamped`, a request's kept on its row (`siprig-request create
 * --param`) on each replay and job of it, a restart's included, the replay
 * line's over the request's, each such run on a lane hash of its own; a
 * request the site creates with params, replayed by a job the site starts,
 * whose preparer sees the runner variable of the site's environment. A param
 * it does not declare fails the replay, and so does a param on a lane it is
 * not wired on, each naming the param. Each run is `runs/<capture stem>/
 * run<id>`, the line its job's log keeps for the capture naming it; its
 * `campaign.json` names each cell's directory, whose verdict names the case
 * and the lane, a skipped cell holding none.
 * With the file `unrunnable` in its directory it states every
 * cell not runnable, and the cell is skipped with its reason; with `fail`
 * it exits 1, and the replay fails naming its last line.
 *
 * The suite builds and drops its OWN database (`@sip/store/test-server`); its
 * binaries are those of `reference-campaign.test.ts`, named by the same
 * variables, and `TOOLCHAIN_TEST_SKIP=1` skips it.
 */
import { drop, on, scratch, served } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { base, PACK, prepared, RUNNER, skipping } from "./base-route.ts"
import { siteOn } from "./base-site.ts"
import { hostedWorkspace, writtenUnder } from "./hosted-workspace.ts"

const CAPTURE = "basic-call.pcapng"
const HEADER = "X-Prepared-Case"
const TAG = "X-Prepared-Tag"
const work = fs.mkdtempSync(path.join(os.tmpdir(), "corpus-preparer-"))
const placed = { workspace: path.join(work, "ws"), database: await scratch("corpus_preparer_test") }
const written = writtenUnder(work, "runner")
const preparer = path.join(placed.workspace, "preparers", "stamp")

const STAMP = {
  "preparer.toml": [
    `schema = "preparer.v1"`,
    `name = "stamp"`,
    `needs = ["b2bua-runner"]`,
    `[params]`,
    `tag = "stamped"`,
    `[run]`,
    `prepare = "./prepare"`,
    ``
  ].join("\n"),
  prepare: [
    `#!/usr/bin/env node`,
    `const fs = require("node:fs")`,
    `const path = require("node:path")`,
    `if (fs.existsSync("fail")) { console.error("no configuration for this batch"); process.exit(1) }`,
    `const out = process.env.SIPRIG_OUT`,
    `const context = JSON.parse(fs.readFileSync(process.env.SIPRIG_CONTEXT, "utf8"))`,
    `fs.writeFileSync(path.join(out, "..", "runner-bin"), process.env.B2BUA_RUNNER_BIN ?? "")`,
    `fs.writeFileSync(path.join(out, "runner.env"), "# where the runner appends its call records\\nB2BUA_CDR_FILE=" + path.join(out, "..", "prepared.cdr.jsonl") + "\\n")`,
    `for (const dir of ["overlays", "unrunnable"]) fs.mkdirSync(path.join(out, dir))`,
    `for (const cell of context.planned) {`,
    `  if (fs.existsSync("unrunnable")) {`,
    `    fs.writeFileSync(path.join(out, "unrunnable", cell.id + ".json"), JSON.stringify({ reason: "not-runnable: stated by the test preparer" }))`,
    `    continue`,
    `  }`,
    `  const calls = JSON.parse(fs.readFileSync(path.join(cell.case, "scenario.json"), "utf8")).calls`,
    `  const headers = Object.fromEntries(calls.map((call) => [call.id, { "${HEADER}": cell.id, "${TAG}": context.params.tag }]))`,
    `  fs.writeFileSync(path.join(out, "overlays", cell.id + ".json"), JSON.stringify({ call_headers: headers }))`,
    `}`,
    ``
  ].join("\n")
}

beforeAll(async () => {
  if (!served || skipping) return
  await prepared(placed, `[cut]\ncall_id_derivation = "counter-prefix"\n`)
  await hostedWorkspace(PACK, placed.workspace, written)
  fs.mkdirSync(preparer, { recursive: true })
  fs.writeFileSync(path.join(preparer, "preparer.toml"), STAMP["preparer.toml"])
  fs.writeFileSync(path.join(preparer, "prepare"), STAMP.prepare, { mode: 0o755 })
  fs.copyFileSync(path.join(PACK, "capture", CAPTURE), path.join(placed.workspace, "pcaps", CAPTURE))
  const added = base(placed, "source-cli.ts", "add", path.join(placed.workspace, "pcaps", CAPTURE), "--cut", "--wait")
  if (added.status !== 0) throw new Error(added.said)
})

afterAll(async () => {
  fs.rmSync(work, { recursive: true, force: true })
  if (served) await drop(placed.database)
})

/** The cells the current population holds of the capture on the reference lane. */
const cellsOf = Effect.gen(function*() {
  const sql = yield* SqlClient
  return yield* sql<{ readonly caseId: string; readonly skipped: string | null }>`
    SELECT case_id AS "caseId", skipped FROM current_cells WHERE capture = ${CAPTURE} AND lane = 'reference' ORDER BY case_id`
})

/** The runs of the capture on the reference lane, oldest first: id, lane hash, bundle path and job. */
const runsOf = Effect.gen(function*() {
  const sql = yield* SqlClient
  return yield* sql<{ readonly id: string; readonly laneHash: string; readonly bundle: string; readonly job: string | null }>`
    SELECT id, lane_hash AS "laneHash", bundle_path AS bundle, job_id AS job FROM runs
    WHERE capture = ${CAPTURE} AND lane = 'reference' ORDER BY id`
})

/** The newest run of the capture on the reference lane, its bundle path as the store keeps it (under the workspace's `runs/`) and as a directory. */
const lastRun = async () => {
  const run = (await on(placed.database, runsOf)).at(-1)!
  return { ...run, dir: path.join(placed.workspace, "runs", run.bundle) }
}

/** The cells a run directory's `campaign.json` lists: each one's case, lane, directory and skip. */
const indexedCells = (run: string) =>
  (JSON.parse(fs.readFileSync(path.join(run, "campaign.json"), "utf8")) as {
    readonly cells: ReadonlyArray<{ readonly cell: { readonly case: string; readonly infra: string }; readonly dir: string; readonly skipped?: unknown }>
  }).cells

/** Whether `file` holds `text`, read as bytes. */
const holds = (file: string, text: string): boolean => fs.existsSync(file) && fs.readFileSync(file).includes(Buffer.from(text))

/** `body` posted as JSON to `url`: the answer's JSON, its status checked. */
const posted = async (url: string, body: unknown): Promise<unknown> => {
  const answer = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) })
  const read = (await answer.json()) as unknown
  expect(answer.status, JSON.stringify(read)).toBe(200)
  return read
}

describe.skipIf(!served || skipping)("a preparer wired on a lane of a capture replay", () => {
  it("stands the lane's system with the variables it wrote, and dials each call with the overlay it wrote for its cell", () => {
    const replayed = base(placed, "replay-cli.ts", "--lane", "reference", CAPTURE)
    expect(replayed.status, replayed.said).toBe(0)
    expect(holds(path.join(placed.workspace, "runs", "_runtime", "prepare-reference", "prepared.cdr.jsonl"), `"call_ref"`)).toBe(true)
    expect(holds(written.capture, `${HEADER}: basic-call-1`)).toBe(true)
    expect(holds(written.capture, `${TAG}: stamped`)).toBe(true)
  })

  it("leaves the run's directory as runs/<capture stem>/run<id>, its index naming the cell's bundle, whose verdict names the case and the lane", async () => {
    const run = await lastRun()
    expect(run.bundle).toBe(path.join("basic-call", `run${run.id}`))
    const cells = indexedCells(run.dir).filter((one) => one.cell.infra === "reference")
    expect(cells.map((one) => [one.cell.case, one.dir])).toEqual([["basic-call-1", "basic-call-1__pivot-replay__reference"]])
    const verdict = JSON.parse(fs.readFileSync(path.join(run.dir, cells[0]!.dir, "verdict.json"), "utf8")) as { readonly case: string; readonly lane: string }
    expect([verdict.case, verdict.lane]).toEqual(["basic-call-1", "reference"])
    expect(fs.existsSync(path.join(run.dir, cells[0]!.dir, "pivot.json"))).toBe(true)
  })

  it("hands it the params a request keeps on its row, each one the replay's line states over them, each run on its own lane hash", async () => {
    const plain = await lastRun()
    const asked = base(placed, "request-cli.ts", "create", "--lane", "reference", "--capture", CAPTURE, "--param", "tag=requested")
    expect(asked.status, asked.said).toBe(0)
    const request = /^request (\d+):/m.exec(asked.said)![1]!
    const replayed = base(placed, "replay-cli.ts", "--request", request)
    expect(replayed.status, replayed.said).toBe(0)
    expect(holds(written.capture, `${TAG}: requested`)).toBe(true)
    const requested = await lastRun()
    const over = base(placed, "replay-cli.ts", "--request", request, "--param", "tag=overridden")
    expect(over.status, over.said).toBe(0)
    expect(holds(written.capture, `${TAG}: overridden`)).toBe(true)
    const overridden = await lastRun()
    expect(new Set([plain.laneHash, requested.laneHash, overridden.laneHash]).size).toBe(3)
  })

  it("hands a request's params to each job of it, a restart's included, its log naming each capture's run", async () => {
    const asked = base(placed, "request-cli.ts", "create", "--lane", "reference", "--capture", CAPTURE, "--param", "tag=jobbed")
    expect(asked.status, asked.said).toBe(0)
    const request = /^request (\d+):/m.exec(asked.said)![1]!
    const started = base(placed, "job-cli.ts", "start", "replay", "--request", request)
    expect(started.status, started.said).toBe(0)
    const job = /^job (\d+): replay of request/m.exec(started.said)![1]!
    const waited = base(placed, "job-cli.ts", "wait", job)
    expect(waited.status, waited.said).toBe(0)
    expect(holds(written.capture, `${TAG}: jobbed`)).toBe(true)
    const run = await lastRun()
    expect(run.job).toBe(job)
    const log = fs.readFileSync(path.join(placed.workspace, "runs", "_jobs", job, "log"), "utf8")
    expect(log).toMatch(new RegExp(`^\\S+Z ${CAPTURE.replace(".", "\\.")}  run${run.id}: `, "m"))
    fs.rmSync(written.capture)
    const restarted = base(placed, "job-cli.ts", "restart", job, "--again")
    expect(restarted.status, restarted.said).toBe(0)
    const again = /^job (\d+): replay of request/m.exec(restarted.said)![1]!
    const rewaited = base(placed, "job-cli.ts", "wait", again)
    expect(rewaited.status, rewaited.said).toBe(0)
    expect(holds(written.capture, `${TAG}: jobbed`)).toBe(true)
  })

  it("fails the replay on a param it does not declare, naming it", () => {
    const replayed = base(placed, "replay-cli.ts", "--lane", "reference", CAPTURE, "--param", "colour=red")
    expect(replayed.status).not.toBe(0)
    expect(replayed.said).toContain("preparer stamp: params.colour: the preparer's [params] declares no colour")
  })

  it("fails a replay stating a param on a lane it is not wired on, naming the param", () => {
    const replayed = base(placed, "replay-cli.ts", "--lane", "simulated", CAPTURE, "--param", "tag=lost")
    expect(replayed.status).not.toBe(0)
    expect(replayed.said).toContain("no preparer is wired on it, so the parameters tag go to none")
  })

  it("skips a cell it states not runnable, with its reason", async () => {
    fs.writeFileSync(path.join(preparer, "unrunnable"), "")
    const replayed = base(placed, "replay-cli.ts", "--lane", "reference", CAPTURE)
    fs.rmSync(path.join(preparer, "unrunnable"))
    expect(replayed.status, replayed.said).toBe(0)
    expect(await on(placed.database, cellsOf)).toEqual([
      { caseId: "basic-call-1", skipped: "blocked:not-runnable: stated by the test preparer" }
    ])
    const run = await lastRun()
    const cell = indexedCells(run.dir).find((one) => one.cell.infra === "reference")!
    expect([cell.cell.case, cell.skipped !== undefined]).toEqual(["basic-call-1", true])
    expect(fs.existsSync(path.join(run.dir, cell.dir, "verdict.json"))).toBe(false)
  })

  it("hands a request the site creates with params to the job the site starts, which stands the runner the site's environment names", async () => {
    const site = await siteOn(placed, work)
    try {
      const created = (await posted(`${site.origin}/api/requests`, {
        lanes: ["reference"],
        selection: { kind: "captures", captures: [CAPTURE] },
        knobs: { params: { tag: "sited" } }
      })) as { readonly created: ReadonlyArray<{ readonly requestId: number }> }
      const started = (await posted(`${site.origin}/api/jobs`, { kind: "replay", requestId: created.created[0]!.requestId })) as {
        readonly jobs: ReadonlyArray<{ readonly id: number }>
      }
      const waited = base(placed, "job-cli.ts", "wait", String(started.jobs[0]!.id))
      expect(waited.status, waited.said).toBe(0)
      expect(holds(written.capture, `${TAG}: sited`)).toBe(true)
      expect(fs.readFileSync(path.join(placed.workspace, "runs", "_runtime", "prepare-reference", "runner-bin"), "utf8")).toBe(RUNNER)
    } finally {
      await site.stop()
    }
  })

  it("fails the replay where it fails, naming its last line", () => {
    fs.writeFileSync(path.join(preparer, "fail"), "")
    const replayed = base(placed, "replay-cli.ts", "--lane", "reference", CAPTURE)
    fs.rmSync(path.join(preparer, "fail"))
    expect(replayed.status).not.toBe(0)
    expect(replayed.said).toContain("preparer stamp: prepare exited 1: no configuration for this batch")
  })
})
