/**
 * `siprig-campaign run`, the command the base image runs for a pack with no
 * run verb (`@sip/siprig` `campaign-cli.ts`), on the reference pack that
 * `SIPRIG_PACK` names, with no workspace: it runs the pack's simulated lane,
 * exits 0, and the store `DATABASE_URL` names holds the run as the
 * `reference` campaign. Its report prints no `summary:` link where no site
 * variable is stated, and the link to that run under the site's port where
 * `SIPRIG_SITE_PORT` states one. A run naming a campaign a pack declares
 * runs its sources on its lanes and is recorded under its name; naming one
 * case, it keeps that case's cells, recorded under that scope. A pack
 * directory holding no manifest exits 2 naming it. The suite builds and drops its OWN database (`@sip/store/test-server`).
 *
 * Its binaries are found as `reference-campaign.test.ts` finds them;
 * `TOOLCHAIN_TEST_SKIP=1` skips the suite.
 */
import { NodeServices } from "@effect/platform-node"
import { manifestOf } from "@sip/siprig/base-campaign"
import { layerOf } from "@sip/siprig/base-campaign-services"
import { CampaignRuns } from "@sip/store"
import { layerFromUrl } from "@sip/store/client"
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import { spawnSync } from "node:child_process"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import REFERENCE_CELLS from "../cases.ts"

const PACK = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const CHECKOUT = path.resolve(PACK, "../..")
const CLI = path.join(CHECKOUT, "ts", "siprig", "src", "campaign-cli.ts")
const TSX = path.join(CHECKOUT, "ts", "siprig", "node_modules", ".bin", "tsx")

const binary = (variable: string, fallback: string): string => process.env[variable] ?? path.join(CHECKOUT, fallback)

const skipping = process.env["TOOLCHAIN_TEST_SKIP"] === "1"
const SCRATCH = await scratch("campaign_cli_test")
const work = fs.mkdtempSync(path.join(os.tmpdir(), "campaign-cli-"))

beforeAll(async () => {
  if (!served) return
  await fresh(SCRATCH)
  await on(SCRATCH, migrated)
})

afterAll(async () => {
  fs.rmSync(work, { recursive: true, force: true })
  if (served) await drop(SCRATCH)
})

/** The site variables a run reads, none of which the process's environment passes on. */
const SITE_VARIABLES = ["SIPRIG_SITE_URL", "SIPRIG_SITE_PORT", "SIPRIG_SITE_BIND"]

/** The lines of `output` that open with `label`. */
const linesOf = (output: string, label: string): ReadonlyArray<string> => output.split("\n").filter((line) => line.startsWith(label))

let runs = 0

/**
 * `siprig-campaign run --lanes simulated --out <run>` with the pack `pack` named, no site
 * variable but those `stated`; its exit code and its output.
 */
const campaign = (pack: string, stated: NodeJS.ProcessEnv = {}, named: ReadonlyArray<string> = ["--lanes", "simulated"]) => {
  const inherited: NodeJS.ProcessEnv = { ...process.env }
  for (const name of SITE_VARIABLES) delete inherited[name]
  const env: NodeJS.ProcessEnv = {
    ...inherited,
    ...stated,
    SIPRIG_PACK: pack,
    SIPRIG_WORKSPACE: "",
    SIPRIG_ENV: "cli-test",
    SIPRIG_SESSIONS: path.join(work, "sessions"),
    DATABASE_URL: urlFor(SCRATCH),
    REPLAY_BIN: binary("REPLAY_BIN", "target/debug/pivot-replay"),
    PIVOT_SCHEMA_BIN: binary("PIVOT_SCHEMA_BIN", "target/release/pivot-schema")
  }
  const ran = spawnSync(TSX, [CLI, "run", ...named, "--out", path.join(work, `run-${++runs}`)], { env, encoding: "utf8" })
  return { code: ran.status, output: `${ran.stdout}${ran.stderr}` }
}

/** A pack of its own declaring the campaign `calls` on the simulated lane, over a copy of the reference pack's cells. */
const declaring = (): string => {
  const dir = path.join(work, "declaring")
  fs.mkdirSync(dir, { recursive: true })
  fs.writeFileSync(
    path.join(dir, "pack.toml"),
    `schema = "pack.v1"\nname = "declaring"\ntitle = "a pack declaring a campaign"\nwrapper = "rigdecl"\n` +
      `[campaign.calls]\ntitle = "the calls"\nsources = ["./calls.ts"]\nlanes = ["simulated"]\n`
  )
  fs.writeFileSync(path.join(dir, "calls.ts"), `export default ${JSON.stringify(REFERENCE_CELLS)}\n`)
  return dir
}

/** The newest run the store holds of the campaign `capture`, the `reference` one where none is named. */
const newestRun = async (capture = "reference") => {
  const read = Effect.gen(function*() {
    const manifest = yield* manifestOf(PACK)
    const services = layerOf(layerFromUrl(urlFor(SCRATCH)), path.join(work, "sessions"), {
      env: "cli-test",
      checkout: CHECKOUT,
      pack: { dir: PACK, manifest }
    })
    return yield* Effect.flatMap(CampaignRuns.Service, (store) => store.read(capture, { limit: 1 })).pipe(Effect.provide(services))
  })
  return (await Effect.runPromise(read.pipe(Effect.provide(NodeServices.layer))))[0]
}

describe.skipIf(!served || skipping)("siprig-campaign run", () => {
  it("runs the pack SIPRIG_PACK names and records it in the store DATABASE_URL names, linking to no site where none is stated", async () => {
    const { code, output } = campaign(PACK)
    expect(code, output).toBe(0)
    expect({ run: linesOf(output, "run: ").length, summary: linesOf(output, "summary:") }, output).toEqual({ run: 1, summary: [] })
    const run = await newestRun()
    expect(run?.lanes.map((lane) => [lane.lane, lane.status, lane.results.map((result) => result.passed)])).toEqual([
      ["simulated", "done", [true, true]]
    ])
  })

  it("links its report to the site SIPRIG_SITE_PORT states, at the run the store holds", async () => {
    const { code, output } = campaign(PACK, { SIPRIG_SITE_PORT: "5391" })
    expect(code, output).toBe(0)
    const run = await newestRun()
    expect(linesOf(output, "summary:"), output).toEqual([`summary: http://127.0.0.1:5391/campaign/reference?run=${run?.id}`])
  })

  it("runs a campaign the pack declares on its lanes over its sources, recorded under its name, not the pack's", async () => {
    const { code, output } = campaign(declaring(), {}, ["--campaign", "calls"])
    expect(code, output).toBe(0)
    const run = await newestRun("calls")
    expect({ scope: run?.scope, lanes: run?.lanes.map((lane) => [lane.lane, lane.results.map((result) => result.passed)]) }).toEqual({
      scope: null,
      lanes: [["simulated", [true, true]]]
    })
    expect(await newestRun("declaring")).toBeUndefined()
  })

  it("runs one case of a declared campaign, recorded partial under that case", async () => {
    const one = REFERENCE_CELLS[0]!.case
    const { code, output } = campaign(declaring(), {}, ["--campaign", "calls", "--case", one])
    expect(code, output).toBe(0)
    const run = await newestRun("calls")
    expect({ scope: run?.scope, cases: run?.lanes[0]?.results.filter((result) => result.skipped === null).map((result) => result.caseId) })
      .toEqual({ scope: one, cases: [expect.stringContaining(one)] })
  })

  it("exits 2 naming the manifest a pack directory lacks", () => {
    const { code, output } = campaign(work)
    expect(code).toBe(2)
    expect(output).toContain("pack.toml")
  })
})
