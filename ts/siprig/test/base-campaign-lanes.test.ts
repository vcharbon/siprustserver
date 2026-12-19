/**
 * The lanes a base campaign run and its validation read (`base-campaign.ts`
 * `catalogOf`): the pack's lane and part files are its defaults (ADR-0060
 * appendix §16), read where no workspace is named; a named workspace's lanes
 * replace them whole, a lane of the pack's never read beside them, and a
 * workspace stating no lane leaves the built-in simulated lane alone.
 */
import { NodeServices } from "@effect/platform-node"
import { LaneCatalog } from "@sip/rig"
import * as Pack from "@sip/rig/pack"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import { catalogOf } from "../src/base-campaign.ts"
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

/** A lane file of a standing system at `ingress`, its called party at a port the OS places. */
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
  `name = "lanes-fixture"`,
  `title = "a pack with lanes of its own"`,
  `wrapper = "riglanes"`,
  `[modules]`,
  `lanes = "./lanes"`,
  ``
].join("\n")

const PACK = dir({ "pack.toml": MANIFEST, "lanes/of-the-pack.toml": lane("127.0.0.1:5270") })

/** The lane ids a run of the fixture pack reads with `workspace` named, none where undefined. */
const idsWith = (workspace: string | undefined) =>
  Effect.runPromise(
    Effect.gen(function*() {
      const manifest = yield* Effect.fromResult(Pack.parse(path.join(PACK, Pack.FILE), MANIFEST))
      return LaneCatalog.ids(yield* catalogOf(PACK, manifest, workspace))
    }).pipe(Effect.provide(NodeServices.layer))
  )

describe("the lanes a base campaign run reads", () => {
  it("are the pack's own where no workspace is named", async () => {
    expect(await idsWith(undefined)).toEqual(["simulated", "of-the-pack"])
  })

  it("are the named workspace's in place of the pack's, a lane of the pack's not read beside them", async () => {
    const workspace = dir({ "lanes/of-the-workspace.toml": lane("127.0.0.1:5272") })
    expect(await idsWith(workspace)).toEqual(["simulated", "of-the-workspace"])
  })

  it("are the built-in simulated lane alone where the named workspace states none", async () => {
    expect(await idsWith(dir({}))).toEqual(["simulated"])
  })

  it("read a lane of the workspace's own under the name a lane of the pack's bears from the workspace's file", async () => {
    const workspace = dir({ "lanes/of-the-pack.toml": lane("127.0.0.1:5274") })
    const files = await Effect.runPromise(
      Effect.gen(function*() {
        const manifest = yield* Effect.fromResult(Pack.parse(path.join(PACK, Pack.FILE), MANIFEST))
        return (yield* catalogOf(PACK, manifest, workspace)).lanes.flatMap((view) => view.kind === "hosted" ? [view.loaded.file] : [])
      }).pipe(Effect.provide(NodeServices.layer))
    )
    expect(files).toEqual([path.join(workspace, "lanes", "of-the-pack.toml")])
  })
})
