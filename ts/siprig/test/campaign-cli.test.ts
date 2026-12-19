/**
 * `siprig-campaign run --audio`: a level other than none, failing or all
 * refuses the line, exit 2, naming the word, before any pack, store or lane
 * is read; a level it reads goes on to the run, here refused for the pack
 * the environment names none of. A campaign the pack does not declare, and a
 * sub-case named without its case, refuse the line, exit 2, before the store
 * opens. A lane whose part refers to a variable the
 * environment leaves unset refuses `validate`, a run naming no lane and a
 * run naming it, exit 2, naming the part's file, its key and the variable; a
 * campaign naming the other lane of a pack of two runs on that lane alone
 * where the line names none, and on the line's lanes where it names some.
 * The runs are DB-bound (its store opens before the run reads its
 * lanes) and the suite creates and drops its own database.
 */
import * as TestServer from "@sip/store/test-server"
import { spawnSync } from "node:child_process"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { tree } from "./kit-harness.ts"

const PACKAGE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const TSX = path.join(PACKAGE, "node_modules/.bin/tsx")

/**
 * `siprig-campaign run <flags…>` with no pack and no workspace in the
 * environment: its exit status and its stderr line of the verb's own, among
 * the runtime's warnings.
 */
const run = (...flags: ReadonlyArray<string>) => {
  const env: NodeJS.ProcessEnv = { ...process.env }
  for (const name of ["SIPRIG_PACK", "SIPRIG_WORKSPACE"]) delete env[name]
  const out = spawnSync(TSX, [path.join(PACKAGE, "src/campaign-cli.ts"), "run", ...flags], {
    cwd: PACKAGE,
    encoding: "utf8",
    env
  })
  return { status: out.status, said: out.stderr.split("\n").find((line) => line.startsWith("siprig-campaign run:")) }
}

describe("siprig-campaign run --audio", () => {
  it("refuses a level it does not read, naming it", () => {
    expect(run("--audio", "loud")).toEqual({
      status: 2,
      said: "siprig-campaign run: --audio loud: the level is none, failing or all"
    })
  })

  it("takes each level it reads on to the run", () => {
    for (const level of ["none", "failing", "all"]) {
      expect(run("--audio", level), level).toEqual({ status: 2, said: "siprig-campaign run: SIPRIG_PACK names no pack" })
    }
  })
})

describe("siprig-campaign run --campaign", () => {
  const manifest = `schema = "pack.v1"\nname = "named-fixture"\ntitle = "a pack whose campaigns a run names"\nwrapper = "rignamed"\n`

  /** `siprig-campaign run <flags…>` on a pack of `text` as its manifest: its exit status and its verb's own stderr line. */
  const onPack = (text: string, ...flags: ReadonlyArray<string>) => {
    const env: NodeJS.ProcessEnv = { ...process.env, SIPRIG_PACK: tree({ "pack.toml": text }) }
    delete env["SIPRIG_WORKSPACE"]
    const out = spawnSync(TSX, [path.join(PACKAGE, "src/campaign-cli.ts"), "run", ...flags], { cwd: PACKAGE, encoding: "utf8", env })
    return { status: out.status, said: out.stderr.split("\n").find((line) => line.startsWith("siprig-campaign run:")) }
  }

  it("refuses a campaign the pack does not declare, naming those it does, before the store opens", () => {
    const declaring = `${manifest}[campaign.calls]\nsources = ["./calls.ts"]\n[campaign.busy]\nsources = ["./busy.ts"]\n`
    expect(onPack(declaring, "--campaign", "other")).toEqual({
      status: 2,
      said: "siprig-campaign run: no campaign other; the campaigns: calls, busy"
    })
    expect(onPack(manifest, "--campaign", "calls")).toEqual({
      status: 2,
      said: "siprig-campaign run: no campaign calls: the pack named-fixture declares none"
    })
  })

  it("refuses a sub-case named without its case", () => {
    expect(run("--subcase", "one")).toEqual({ status: 2, said: "siprig-campaign run: --subcase is given with its --case" })
  })
})

/** A lane of a standing proxy whose part `store` refers to `${DARK_PORT}`, which no default backs. */
const DARK_LANE = `schema = "lane.v1"\nclock = "real"\n[sip]\nlifecycle = "standing"\n[[target.chain]]\nname = "proxy"\n` +
  `caller_side = "127.0.0.1:5276"\ncalled_side = "127.0.0.1:5276"\nmedia = false\ncall_id = "replaced"\n` +
  `[target.caller]\nhost = "127.0.0.1"\n[target.called]\nhost = "127.0.0.1"\n[backend]\nmode = "none"\n` +
  `[backend.http_budget]\nnew_call_ms = 2000\nfollow_up_ms = 2000\ntransit_ms = 1\n[parts]\nstore = "a"\n`

/** A pack whose one lane, {@link DARK_LANE}, names a part referring to `${DARK_PORT}`. */
const DARK_PACK = tree({
  "pack.toml": `schema = "pack.v1"\nname = "dark-fixture"\ntitle = "a pack with a lane its environment may leave dark"\nwrapper = "rigdark"\n` +
    `[modules]\nlanes = "./lanes"\n`,
  "parts/store.schema.json": JSON.stringify({ type: "object", required: ["address"], properties: { address: { type: "string" } } }),
  "lanes/dark.toml": DARK_LANE,
  "targets/store/a.toml": `address = "127.0.0.1:\${DARK_PORT}"\n`
})

/** {@link DARK_PACK} with a second lane, `clear`, of no part, and a campaign naming it alone. */
const TWO_LANE_PACK = tree({
  "pack.toml": `schema = "pack.v1"\nname = "two-lane-fixture"\ntitle = "a pack whose campaign names one of its two lanes"\nwrapper = "rigtwo"\n` +
    `[modules]\nlanes = "./lanes"\n[campaign.clear-only]\nsources = ["./calls.ts"]\nlanes = ["clear"]\n`,
  "parts/store.schema.json": JSON.stringify({ type: "object", required: ["address"], properties: { address: { type: "string" } } }),
  "lanes/dark.toml": DARK_LANE,
  "lanes/clear.toml": DARK_LANE.replaceAll("5276", "5278").replace(`[parts]\nstore = "a"\n`, ""),
  "targets/store/a.toml": `address = "127.0.0.1:\${DARK_PORT}"\n`
})

/** What a run of the fixture says of its held-out lane. */
const HELD_OUT = `${path.join(DARK_PACK, "targets/store/a.toml")}: address: \${DARK_PORT} is unset or empty: a run naming no lane asks for every lane`

/** `siprig-campaign <verb…>` on {@link DARK_PACK} (or the pack `stated` names), `DARK_PORT` unset, no workspace, under `stated`: the process's outcome. */
const spawnedOn = (stated: NodeJS.ProcessEnv, ...args: ReadonlyArray<string>) => {
  const env: NodeJS.ProcessEnv = { ...process.env, SIPRIG_PACK: DARK_PACK, ...stated }
  for (const name of ["SIPRIG_WORKSPACE", "DARK_PORT"]) delete env[name]
  return spawnSync(TSX, [path.join(PACKAGE, "src/campaign-cli.ts"), ...args], { cwd: PACKAGE, encoding: "utf8", env })
}

/** {@link spawnedOn}'s exit status and its verb's own stderr line, the one starting with `prefix`. */
const onDark = (stated: NodeJS.ProcessEnv, prefix: string, ...args: ReadonlyArray<string>) => {
  const out = spawnedOn(stated, ...args)
  return { status: out.status, said: out.stderr.split("\n").find((line) => line.startsWith(prefix)) }
}

describe("a lane whose part refers to a variable left unset", () => {
  it("refuses a validation, which checks the cases against every lane, naming the file, the key and the variable", () => {
    expect(onDark({}, "siprig-campaign validate:", "validate")).toEqual({ status: 2, said: `siprig-campaign validate: ${HELD_OUT}` })
  })

  describe.skipIf(!TestServer.served)("on a store", () => {
    const DATABASE = `siprig_campaign_cli_dark_${process.pid}`
    beforeAll(async () => {
      await TestServer.fresh(DATABASE)
      await TestServer.on(DATABASE, TestServer.migrated)
    })
    afterAll(() => TestServer.drop(DATABASE))

    it("refuses a run naming no lane, and one naming it, before any call", () => {
      const stated = { DATABASE_URL: TestServer.urlFor(DATABASE) }
      expect(onDark(stated, "campaign run:", "run")).toEqual({ status: 2, said: `campaign run: ${HELD_OUT}` })
      expect(onDark(stated, "campaign run:", "run", "--lanes", "dark")).toEqual({
        status: 2,
        said: `campaign run: ${path.join(DARK_PACK, "targets/store/a.toml")}: address: \${DARK_PORT} is unset or empty`
      })
    })

    it("runs a campaign naming one lane on that lane alone where the line names none, and on the line's where it names some", () => {
      const stated = { DATABASE_URL: TestServer.urlFor(DATABASE) }
      const declaring = { ...stated, SIPRIG_PACK: TWO_LANE_PACK }
      const out = ["--out", fs.mkdtempSync(path.join(os.tmpdir(), "campaign-cli-two-lane-"))]
      const fallback = spawnedOn(declaring, "run", "--campaign", "clear-only", ...out)
      expect(fallback.stdout).toMatch(/^campaign run of clear-only in siprig on clear: /m)
      const named = onDark(declaring, "campaign run:", "run", "--campaign", "clear-only", "--lanes", "dark", ...out)
      expect(named).toEqual({
        status: 2,
        said: `campaign run: ${path.join(TWO_LANE_PACK, "targets/store/a.toml")}: address: \${DARK_PORT} is unset or empty`
      })
      fs.rmSync(out[1]!, { recursive: true, force: true })
    })
  })
})
