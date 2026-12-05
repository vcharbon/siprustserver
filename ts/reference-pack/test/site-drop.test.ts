/**
 * The base's site over the reference pack (`@sip/siprig` `site-main.ts`), in
 * a fresh workspace holding the pack's reference lane, its store migrated by
 * `siprig-store migrate`: `GET /api/lanes` lists the simulated lane and the
 * workspace's, and the pack's committed capture dropped on `POST
 * /api/captures` at level `none` is taken by the base's inbox job into the
 * workspace's `pcaps/`, unchanged, then ingested and cut by the ingest job it
 * launches, so the store holds the capture in its population and its cut
 * with no further step. A drop stated at an anonymised level is refused by
 * the inbox job, the base shipping no anonymiser, its file kept in the inbox.
 *
 * The suite builds and drops its OWN database (`@sip/store/test-server`).
 */
import { drop, on, scratch, served } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import type { ChildProcess } from "node:child_process"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { heldOf, PACK, prepared, skipping, started, until } from "./base-route.ts"
import { freeAddresses, hostedWorkspace, writtenUnder } from "./hosted-workspace.ts"

const CAPTURE = "basic-call.pcapng"
const ANONYMISED = "emergency-call.pcapng"
const work = fs.mkdtempSync(path.join(os.tmpdir(), "site-drop-"))
const placed = { workspace: path.join(work, "ws"), database: await scratch("site_drop_test") }
let site: ChildProcess | undefined
let origin = ""
let ended: string | undefined

beforeAll(async () => {
  if (!served || skipping) return
  await prepared(placed, `[cut]\ncall_id_derivation = "counter-prefix"\n`)
  await hostedWorkspace(PACK, placed.workspace, writtenUnder(work, "runner"))
  const config = path.join(work, "site.config.json")
  fs.writeFileSync(config, JSON.stringify({
    caseRoots: [],
    triage: {
      registry: path.join(placed.workspace, "state", "registry.json"),
      repoRoot: placed.workspace,
      corpus: path.join(placed.workspace, "artifacts"),
      sessions: path.join(placed.workspace, "runs")
    }
  }))
  const [address] = await freeAddresses(["tcp"])
  origin = `http://${address}`
  site = started(placed, "site-main.ts", path.join(work, "site.log"), {
    SIPRIG_SITE_CONFIG: config,
    SIPRIG_SITE_PORT: address!.split(":")[1]!
  })
  site.once("exit", (code, signal) => {
    ended = `exited with code ${code} (signal ${signal})`
  })
  await until(async () => {
    if (ended !== undefined) throw new Error(`the site ${ended}: ${fs.readFileSync(path.join(work, "site.log"), "utf8")}`)
    return fetch(`${origin}/api/lanes`).then((answer) => answer.ok, () => false)
  })
})

afterAll(async () => {
  if (site !== undefined && ended === undefined) {
    const exited = new Promise((resolve) => site!.once("exit", resolve))
    site.kill("SIGTERM")
    await exited
  }
  fs.rmSync(work, { recursive: true, force: true })
  if (served) await drop(placed.database)
})

/** The jobs the store holds, once none of them is queued or running. */
const settledJobs = async (count: number) => {
  let jobs: ReadonlyArray<{ readonly kind: string; readonly status: string }> = []
  await until(async () => {
    jobs = (await on(placed.database, heldOf)).jobs
    return jobs.length >= count && jobs.every((job) => job.status !== "queued" && job.status !== "running")
  })
  return jobs
}

/** The committed capture `name` dropped on the site at `level`: the answer's body. */
const dropped = async (name: string, level: string) => {
  const form = new FormData()
  form.append("file", new Blob([fs.readFileSync(path.join(PACK, "capture", name))]), name)
  form.append("level", level)
  const answer = await fetch(`${origin}/api/captures`, { method: "POST", body: form })
  expect(answer.status).toBe(200)
  return (await answer.json()) as { readonly capture: string; readonly started: boolean; readonly detail: string }
}

describe.skipIf(!served || skipping)("the base's site, its lanes and a drop", () => {
  it("lists the simulated lane and the workspace's lane, the simulated one first", async () => {
    const answer = (await (await fetch(`${origin}/api/lanes`)).json()) as { readonly lanes: ReadonlyArray<{ readonly lane: string }> }
    expect(answer.lanes.map((one) => one.lane)).toEqual(["simulated", "reference"])
  })

  it("takes a drop at level none into pcaps/, then ingests and cuts it", async () => {
    const accepted = await dropped(CAPTURE, "none")
    expect(accepted, accepted.detail).toMatchObject({ capture: CAPTURE, started: true })
    const jobs = await settledJobs(2)
    expect(jobs).toEqual([{ kind: "inbox", status: "done" }, { kind: "ingest", status: "done" }])
    expect(fs.readFileSync(path.join(placed.workspace, "pcaps", CAPTURE))).toEqual(fs.readFileSync(path.join(PACK, "capture", CAPTURE)))
    expect(fs.readdirSync(path.join(placed.workspace, "inbox"))).toEqual([])
    const held = await on(placed.database, heldOf)
    expect({ population: held.population, cuts: held.cuts, cases: held.cases.length }).toEqual({
      population: [{ capture: CAPTURE, failed: null }],
      cuts: [{ capture: CAPTURE, broke: null }],
      cases: 1
    })
  })

  it("refuses a drop at an anonymised level, keeping its file in the inbox", async () => {
    const accepted = await dropped(ANONYMISED, "keep-all-ips")
    expect(accepted, accepted.detail).toMatchObject({ started: true })
    const jobs = await settledJobs(3)
    expect(jobs[2]).toEqual({ kind: "inbox", status: "failed" })
    const log = await on(placed.database, Effect.gen(function*() {
      const sql = yield* SqlClient
      return yield* sql<{ readonly log: string }>`SELECT log_path AS log FROM jobs WHERE kind = 'inbox' AND status = 'failed'`
    }))
    expect(fs.readFileSync(log[0]!.log, "utf8")).toContain("the base ships no anonymiser")
    expect(fs.readdirSync(path.join(placed.workspace, "inbox"))).toContain(ANONYMISED)
    expect(fs.existsSync(path.join(placed.workspace, "pcaps", ANONYMISED))).toBe(false)
  })
})
