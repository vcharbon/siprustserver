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
 * The reference pack declares no campaign: the site lists none and offers no
 * start. Over a pack declaring two, it lists both, never run, offers the
 * start of each on every lane, its declared lanes the default, and `POST
 * /api/jobs` starts one as the pack's own campaign verb, `run` then the
 * job's arguments, on every lane where the campaign states none; a case,
 * sub-case or collection starting with `-` is refused, 400, naming it. Over a workspace whose lane file is refused, the site still starts, lists
 * no lane and says why in its log.
 *
 * The suite builds and drops its OWN database (`@sip/store/test-server`).
 */
import { drop, on, scratch, served } from "@sip/store/test-server"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { heldOf, PACK, prepared, skipping, until } from "./base-route.ts"
import { type Site, siteOn } from "./base-site.ts"
import { hostedWorkspace, writtenUnder } from "./hosted-workspace.ts"

const CAPTURE = "basic-call.pcapng"
const work = fs.mkdtempSync(path.join(os.tmpdir(), "site-drop-"))
const placed = { workspace: path.join(work, "ws"), database: await scratch("site_drop_test") }
let site: Site | undefined
let origin = ""

beforeAll(async () => {
  if (!served || skipping) return
  await prepared(placed, `[cut]\ncall_id_derivation = "counter-prefix"\n`)
  await hostedWorkspace(PACK, placed.workspace, writtenUnder(work, "runner"))
  site = await siteOn(placed, work)
  origin = site.origin
})

afterAll(async () => {
  await site?.stop()
  fs.rmSync(work, { recursive: true, force: true })
  if (served) await drop(placed.database)
})

/** A lane of a standing system the pack does not start, at an RFC 5737 address. */
const STANDING_LANE = [
  `schema = "lane.v1"`,
  `clock = "real"`,
  `[sip]`,
  `lifecycle = "standing"`,
  `up = "start the system by hand"`,
  `[[target.chain]]`,
  `name = "proxy"`,
  `caller_side = "192.0.2.10:5270"`,
  `called_side = "192.0.2.10:5270"`,
  `media = false`,
  `call_id = "replaced"`,
  `[target.caller]`,
  `host = "127.0.0.1"`,
  `[target.called]`,
  `host = "127.0.0.1"`,
  `[backend]`,
  `mode = "none"`,
  `[backend.http_budget]`,
  `new_call_ms = 2000`,
  `follow_up_ms = 2000`,
  `transit_ms = 1`,
  ``
].join("\n")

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

  it("lists no campaign of the reference pack, which declares none, and offers no start", async () => {
    expect(await (await fetch(`${origin}/api/campaign`)).json()).toEqual([])
    const view = (await (await fetch(`${origin}/api/campaign/reference`)).json()) as { readonly launch: unknown }
    expect(view.launch).toBeNull()
  })

  it("lists a campaign the workspace's rig.toml declares since the site started, and offers its start", async () => {
    const file = path.join(placed.workspace, "rig.toml")
    const before = fs.readFileSync(file, "utf8")
    fs.writeFileSync(file, `${before}\n[campaign.nightly]\ntitle = "Every night"\ncases = ["cases/*.ts"]\nlanes = ["simulated"]\n`)
    try {
      expect(await (await fetch(`${origin}/api/campaign`)).json()).toEqual([{ capture: "nightly", title: "Every night" }])
      const view = (await (await fetch(`${origin}/api/campaign/nightly`)).json()) as { readonly launch: { readonly defaultLanes: ReadonlyArray<string> } }
      expect(view.launch.defaultLanes).toEqual(["simulated"])
    } finally {
      fs.writeFileSync(file, before)
    }
  })

  it("lists each campaign a pack declares, never run, offers its start, refuses a case, sub-case or collection starting with -, and starts it as the pack's campaign verb, on every lane where it states none", async () => {
    const declaring = path.join(work, "declaring")
    const said = path.join(work, "campaign-args")
    fs.mkdirSync(path.join(declaring, "bin"), { recursive: true })
    fs.writeFileSync(
      path.join(declaring, "pack.toml"),
      `schema = "pack.v1"\nname = "declaring"\ntitle = "a pack declaring two campaigns"\nwrapper = "rigdecl"\n` +
        `[image]\nbinaries = "./bin"\n[modules]\nlanes = "./lanes"\n` +
        `[campaign.calls]\ntitle = "the calls"\nsources = ["./calls.ts"]\nlanes = ["simulated"]\n` +
        `[campaign.busy]\nsources = ["./busy.ts"]\n`
    )
    fs.mkdirSync(path.join(declaring, "lanes"))
    fs.writeFileSync(path.join(declaring, "lanes", "standing.toml"), STANDING_LANE)
    fs.writeFileSync(path.join(declaring, "bin", "siprig-campaign"), `#!/bin/sh\nprintf '%s\\n' "$@" > '${said}'\n`, { mode: 0o755 })
    const served = path.join(work, "declaring-site")
    fs.mkdirSync(served)
    const other = await siteOn(placed, served, { SIPRIG_PACK: declaring, SIPRIG_WORKSPACE: "" })
    try {
      expect(await (await fetch(`${other.origin}/api/campaign`)).json()).toEqual([
        { capture: "busy", title: "busy" },
        { capture: "calls", title: "the calls" }
      ])
      const view = (await (await fetch(`${other.origin}/api/campaign/calls`)).json()) as {
        readonly title: string
        readonly own: string | null
        readonly launch: { readonly defaultLanes: ReadonlyArray<string>; readonly lanes: ReadonlyArray<{ readonly lane: string; readonly refused: string | null }> }
      }
      expect({ title: view.title, own: view.own, defaultLanes: view.launch.defaultLanes, lanes: view.launch.lanes.map((one) => [one.lane, one.refused]) })
        .toEqual({ title: "the calls", own: "siprig", defaultLanes: ["simulated"], lanes: [["simulated", null], ["standing", null]] })
      const start = (body: Record<string, unknown>) =>
        fetch(`${other.origin}/api/jobs`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ kind: "campaign", capture: "calls", lanes: [], ...body })
        })
      for (const field of ["case", "subcase", "collection"]) {
        const refused = await start({ case: "c1", [field]: "--out=/x" })
        expect([refused.status, (await refused.json() as { readonly detail: string }).detail])
          .toEqual([400, `${field}: a value starting with "-" is no ${field}`])
      }
      expect(fs.existsSync(said)).toBe(false)
      const answer = await start({})
      const started = (await answer.json()) as { readonly jobs: ReadonlyArray<{ readonly id: number; readonly kind: string }> }
      expect(answer.status, JSON.stringify(started)).toBe(200)
      expect(started.jobs.map((job) => job.kind)).toEqual(["campaign"])
      await until(async () => fs.existsSync(said) && fs.readFileSync(said, "utf8").endsWith("\n"))
      expect(fs.readFileSync(said, "utf8").trim().split("\n")).toEqual([
        "run",
        "--job",
        String(started.jobs[0]!.id),
        "--campaign",
        "calls",
        "--lanes",
        "simulated"
      ])
      fs.rmSync(said)
      const running = `campaign job ${started.jobs[0]!.id} is running: one campaign run at a time`
      let every = await start({ capture: "busy" })
      await until(async () => {
        if (every.status !== 400 || (await every.clone().json() as { readonly detail: string }).detail !== running) return true
        every = await start({ capture: "busy" })
        return false
      })
      expect(every.status, JSON.stringify(await every.clone().json())).toBe(200)
      await until(async () => fs.existsSync(said) && fs.readFileSync(said, "utf8").endsWith("\n"))
      expect(fs.readFileSync(said, "utf8").trim().split("\n").slice(3)).toEqual(["--campaign", "busy", "--lanes", "simulated,standing"])
    } finally {
      await other.stop()
    }
  })

  it("holds out a lane whose file does not read, saying why in its log, and lists the others", async () => {
    await site?.stop()
    fs.writeFileSync(path.join(placed.workspace, "lanes", "broken.toml"), `schema = "lane.v1"\n`)
    const restarted = path.join(work, "restarted")
    fs.mkdirSync(restarted)
    site = await siteOn(placed, restarted)
    const answer = (await (await fetch(`${site.origin}/api/lanes`)).json()) as { readonly lanes: ReadonlyArray<unknown> }
    expect(answer.lanes).toHaveLength(2)
    const log = fs.readFileSync(path.join(restarted, "site.log"), "utf8")
    expect(log).toContain("broken.toml")
  })
})
