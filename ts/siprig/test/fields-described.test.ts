/** Every key a reader may state in a file of the rig says what it is. */
import { NodeServices } from "@effect/platform-node"
import { Fields, Formats, RigPath } from "@sip/rig"
import * as Effect from "effect/Effect"
import * as path from "node:path"
import { expect, it } from "vitest"
import { FORMATS } from "../src/base-workspace.ts"

const PACKS = ["reference-pack", "foreign-system-example"].map((name) => path.join(import.meta.dirname, "../..", name))

it("every key of the lane file, of each manifest, of the workspace's file, of a case and of each part of the packs here has a description", async () => {
  const parts = await Effect.forEach(PACKS, (pack) => RigPath.load({ pack })).pipe(
    Effect.map((paths) => paths.flatMap((rig) => [...rig.parts.values()].map(Formats.ofPart))),
    Effect.provide(NodeServices.layer),
    Effect.runPromise
  )
  const undescribed = [...Formats.OF_THE_RIG, ...FORMATS, ...parts].flatMap(({ fields, name }) =>
    fields().filter(({ description }) => description === undefined).map(({ path }) => `${name}: ${Fields.keyOf(path)}`))
  expect(undescribed).toEqual([])
})
