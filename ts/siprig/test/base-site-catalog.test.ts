/**
 * The lanes the base's site lists (`base-site-catalog.ts`): those a campaign
 * run of the named pack reads, the named workspace's in place of the pack's,
 * the first one the site's default lane, the pack's title its title; with no
 * pack named, no lane and the title "siprig"; a refused lane file or preparer
 * leaves it no lane; a refused manifest fails it.
 */
import { NodeServices } from "@effect/platform-node"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import { afterAll, describe, expect, it } from "vitest"
import { sitePackOf } from "../src/base-site-catalog.ts"
import { tree } from "./kit-harness.ts"

const made: Array<string> = []
afterAll(() => {
  for (const dir of made) fs.rmSync(dir, { recursive: true, force: true })
})

/** A tree of `files`, removed after the suite. */
const dir = (files: Readonly<Record<string, string>>): string => {
  const root = tree(files)
  made.push(root)
  return root
}

/** A lane file of a standing system at `ingress`. */
const lane = (ingress: string): string =>
  [
    `schema = "lane.v1"`,
    `clock = "real"`,
    `[sip]`,
    `lifecycle = "standing"`,
    `up = "start the system by hand"`,
    `[[target.chain]]`,
    `name = "proxy"`,
    `caller_side = "${ingress}"`,
    `called_side = "${ingress}"`,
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

const MANIFEST = [
  `schema = "pack.v1"`,
  `name = "site-lanes-fixture"`,
  `title = "a pack the site lists the lanes of"`,
  `wrapper = "rigsite"`,
  `[modules]`,
  `lanes = "./lanes"`,
  ``
].join("\n")

const PACK = dir({ "pack.toml": MANIFEST, "lanes/of-the-pack.toml": lane("192.0.2.10:5270") })

/** What the base's site lists under `env`: its title, its lane ids and its default lane, or why it does not start. */
const listed = (env: NodeJS.ProcessEnv) =>
  Effect.runPromise(
    sitePackOf(env).pipe(
      Effect.map((pack) => ({ title: pack.title, lanes: pack.lanes.lanes.map((one) => one.id), defaultLane: pack.defaultLane })),
      Effect.catch((error) => Effect.succeed({ refused: error.message })),
      Effect.provide(NodeServices.layer)
    )
  )

describe("the lanes the base's site lists", () => {
  it("are the pack's own where no workspace is named, the first the default", async () => {
    expect(await listed({ SIPRIG_PACK: PACK })).toEqual({
      title: "a pack the site lists the lanes of",
      lanes: ["simulated", "of-the-pack"],
      defaultLane: "simulated"
    })
  })

  it("are the named workspace's in place of the pack's", async () => {
    const workspace = dir({ "lanes/of-the-workspace.toml": lane("192.0.2.20:5272") })
    expect(await listed({ SIPRIG_PACK: PACK, SIPRIG_WORKSPACE: workspace })).toMatchObject({
      lanes: ["simulated", "of-the-workspace"]
    })
  })

  it("are none where no pack is named, the site titled siprig", async () => {
    expect(await listed({})).toEqual({ title: "siprig", lanes: [], defaultLane: "" })
  })

  it("are none where a lane file or a preparer of the pack is refused, the site still titled by its manifest", async () => {
    const workspace = dir({ "lanes/of-the-workspace.toml": lane("192.0.2.20:5272"), "lanes/broken.toml": `schema = "lane.v1"\n` })
    expect(await listed({ SIPRIG_PACK: PACK, SIPRIG_WORKSPACE: workspace })).toEqual({
      title: "a pack the site lists the lanes of",
      lanes: [],
      defaultLane: ""
    })
    const preparer = dir({
      "lanes/of-the-workspace.toml": lane("192.0.2.20:5272"),
      "preparers/bare/preparer.toml": `schema = "preparer.v1"\nname = "bare"\nneeds = []\n[run]\nprepare = "./prepare"\n`
    })
    expect(await listed({ SIPRIG_PACK: PACK, SIPRIG_WORKSPACE: preparer })).toMatchObject({ lanes: [] })
  })

  it("refuse the site where the pack's manifest does not read", async () => {
    const broken = dir({ "pack.toml": `schema = "pack.v1"\n` })
    expect(await listed({ SIPRIG_PACK: broken })).toMatchObject({ refused: expect.stringContaining("pack.toml") })
  })
})
