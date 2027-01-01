/**
 * Writes the published JSON Schemas of the report formats this package owns
 * under `schemas/`, one file per format: `tsx bin/schemas.ts`. No test
 * compares them with the committed files: run it after a change to a format.
 */
import { NodeRuntime, NodeServices } from "@effect/platform-node"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as path from "node:path"
import { PUBLISHED } from "../src/schemas.js"

const program = Effect.gen(function*() {
  const fs = yield* FileSystem.FileSystem
  const dir = path.join(import.meta.dirname, "..", "schemas")
  for (const [file, text] of Object.entries(PUBLISHED)) {
    yield* fs.writeFileString(path.join(dir, file), text())
    yield* Effect.log(`wrote schemas/${file}`)
  }
})

NodeRuntime.runMain(program.pipe(Effect.provide(NodeServices.layer)))
