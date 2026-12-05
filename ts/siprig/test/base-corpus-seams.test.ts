/**
 * The base's corpus seams (`base-tools.ts`, `base-launcher.ts`,
 * `base-deployment.ts`): the generator states the workspace's Call-ID
 * derivation, `none` where `rig.toml` states none, and names the workspace's
 * statement of the system under test where it holds one; a cut is decided by
 * that statement and `rig.toml` too; a job kind runs the base's own entry
 * point by path, a kind the base composes none for refused.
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

  it("refuses a kind it composes no entry point for, naming it", async () => {
    const refused = await Effect.runPromise(Effect.flip(entryOf("campaign")))
    expect(refused.message).toContain("campaign")
  })
})
