/**
 * The base's corpus seams (`base-tools.ts`, `base-launcher.ts`,
 * `base-deployment.ts`): the generator states the workspace's Call-ID
 * derivation, `none` where `rig.toml` states none, and names the workspace's
 * statement of the system under test where it holds one; a cut is decided by
 * that statement and `rig.toml` too; a job kind runs the base's own entry
 * point by path, but a campaign job, which runs the pack's own campaign verb
 * where its image's binaries hold one.
 */
import { NodeServices } from "@effect/platform-node"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import { derivationOf } from "../src/base-deployment.ts"
import { entryOf, PACKAGE, TSX } from "../src/base-launcher.ts"
import { decidesOf, generatorOf, placesOf } from "../src/base-tools.ts"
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

const CHECKOUT = "/opt/base"

/** The derivation the workspace at `root` states, or why it is refused. */
const derivation = (root: string | undefined) =>
  Effect.runPromise(
    derivationOf(root).pipe(Effect.catch((refused) => Effect.succeed(`refused: ${refused.reason}`)), Effect.provide(NodeServices.layer))
  )

describe("the base's case generator on the corpus route", () => {
  it("joins legs by the derivation rig.toml states, none where it states none or no workspace is named", async () => {
    expect(await derivation(dir({ "rig.toml": `[cut]\ncall_id_derivation = "counter-prefix"\n` }))).toBe("counter-prefix")
    expect(await derivation(dir({ "rig.toml": "" }))).toBe("none")
    expect(await derivation(undefined)).toBe("none")
    expect(await derivation(dir({ "rig.toml": `[cut]\ncall_id_derivation = "guess"\n` }))).toMatch(/^refused: .*call_id_derivation/)
  })

  it("names the workspace's statement where it holds one, and is decided by it and by rig.toml", () => {
    const stated = dir({ "rig.toml": "", "sut-statement.json": `{"captures":{}}\n` })
    const places = placesOf({ SIPFLOW: "/opt/base/bin/sipflow" }, CHECKOUT, "/opt/base/tsx", stated, "none")
    expect(generatorOf(places).argv.slice(2)).toEqual(["--call-id-derivation", "none", "--stated-sut", path.join(stated, "sut-statement.json")])
    expect(decidesOf(places).cut.slice(-2).map((one) => path.resolve(CHECKOUT, one)))
      .toEqual([path.join(stated, "sut-statement.json"), path.join(stated, "rig.toml")])
    expect(decidesOf(places).extraction).toEqual(["bin/sipflow"])
    const bare = placesOf({}, CHECKOUT, "/opt/base/tsx", dir({ "rig.toml": "" }), "counter-prefix")
    expect(generatorOf(bare).argv.slice(2)).toEqual(["--call-id-derivation", "counter-prefix"])
  })
})

describe("the base's launcher", () => {
  it("runs an ingest job as the base's source add, by path under its tsx", async () => {
    expect(await Effect.runPromise(entryOf("ingest"))).toEqual([TSX, path.join(PACKAGE, "src", "source-cli.ts"), "add"])
  })

  const BASE_RUN = [TSX, path.join(PACKAGE, "src", "campaign-cli.ts"), "run"]

  /** A pack at a new tree of `files`, its manifest naming `binaries` as its image's binaries where given. */
  const served = (files: Parameters<typeof tree>[0], binaries?: string) => {
    const root = tree(files)
    made.push(root)
    const image = binaries === undefined ? {} : { image: { binaries } }
    return { dir: root, manifest: { schema: "pack.v1" as const, name: "p", title: "p", wrapper: "rigp", ...image } }
  }

  it("runs a campaign job as the pack's own campaign verb where its binaries hold it, by path, then run", async () => {
    const pack = served({ "bin/siprig-campaign": { script: "#!/bin/sh\nexit 0\n" } }, "./bin")
    expect(await Effect.runPromise(entryOf("campaign", pack))).toEqual([path.join(pack.dir, "bin", "siprig-campaign"), "run"])
  })

  it("runs a campaign job as the base's campaign run where the pack ships no verb, or none executable, or no pack is named", async () => {
    expect(await Effect.runPromise(entryOf("campaign"))).toEqual(BASE_RUN)
    expect(await Effect.runPromise(entryOf("campaign", served({ "bin/other": "" }, "./bin")))).toEqual(BASE_RUN)
    expect(await Effect.runPromise(entryOf("campaign", served({ "bin/siprig-campaign": "not executable" }, "./bin")))).toEqual(BASE_RUN)
    expect(await Effect.runPromise(entryOf("campaign", served({ "bin/siprig-campaign": { script: "#!/bin/sh\n" } })))).toEqual(BASE_RUN)
  })

  it("runs no other kind as the pack's verb of that name", async () => {
    const pack = served({ "bin/siprig-replay": { script: "#!/bin/sh\nexit 0\n" } }, "./bin")
    expect(await Effect.runPromise(entryOf("replay", pack))).toEqual([TSX, path.join(PACKAGE, "src", "replay-cli.ts")])
  })
})
