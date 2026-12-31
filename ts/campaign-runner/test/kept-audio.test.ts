/** The audio a campaign removes at the end of a cell that passes (`kept-audio.ts`): the files the replay keeps, and `media/` with them. */
import { NodeServices } from "@effect/platform-node"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, expect, test } from "vitest"
import type { Cell, CellResult } from "../src/cell.js"
import { prune } from "../src/kept-audio.js"

const root = fs.mkdtempSync(path.join(os.tmpdir(), "kept-audio-"))
afterAll(() => fs.rmSync(root, { recursive: true, force: true }))

/** A cell that ended `status`, its bundle holding the audio `files`. */
const ended = (name: string, status: "pass" | "failure", files: ReadonlyArray<string>) => {
  const bundle = path.join(root, name)
  fs.mkdirSync(path.join(bundle, "media"), { recursive: true })
  for (const file of files) fs.writeFileSync(path.join(bundle, "media", file), "")
  const checks = status === "pass" ? [] : [{ anchor: "A", kind: "final", expected: "200", got: "486" }]
  const result = { cell: { ref: name, subcase: "" }, status, message: "", verdict: "", failedStep: null, rfcGating: null, checks }
  return { ...result, bundle } as unknown as CellResult<Cell> & { readonly bundle: string }
}

const mediaOf = ({ bundle }: { readonly bundle: string }): ReadonlyArray<string> | undefined => {
  const dir = path.join(bundle, "media")
  return fs.existsSync(dir) ? fs.readdirSync(dir).sort() : undefined
}

test("under `failing` a cell that passes loses the files per stream and per listener, then `media/`, and no other file", async () => {
  const kept = ["heard-by-A.wav", "heard-by-B-1.wav", "stream-0.wav"]
  const cells = [ended("alone", "pass", kept), ended("beside", "pass", [...kept, "notes.wav"]), ended("red", "failure", kept)]
  await Effect.runPromise(prune("failing", [], cells).pipe(Effect.provide(NodeServices.layer)))
  expect(cells.map(mediaOf)).toEqual([undefined, ["notes.wav"], kept])
})
