/**
 * The cases a cut left on disk (`Cut.casesOf`), against the number its
 * generator states it wrote: fewer fail the capture, naming both numbers, and
 * so does an output directory that is gone, whatever the number: a cut whose
 * files were removed under it is never recorded as a whole one.
 */
import { NodeServices } from "@effect/platform-node"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, expect, it } from "vitest"
import { casesOf } from "../../src/cut/cut.js"

const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "cases-of-test-"))
afterAll(() => fs.rmSync(outDir, { recursive: true, force: true }))

const read = (written: number) =>
  Effect.runPromise(casesOf(outDir, written).pipe(Effect.map((cases) => cases.map((one) => one.id)), Effect.provide(NodeServices.layer)))

it("reads the cases a cut wrote, and fails where some of them are gone", async () => {
  for (const id of ["call-1", "call-2"]) {
    fs.mkdirSync(path.join(outDir, "cases", id), { recursive: true })
    fs.writeFileSync(path.join(outDir, "cases", id, `${id}.v3.json`), "{}")
  }
  expect(await read(2)).toEqual(["call-1", "call-2"])
  fs.rmSync(path.join(outDir, "cases", "call-1"), { recursive: true })
  await expect(read(2)).rejects.toThrow("1 of the 2 case(s) written")
  fs.rmSync(outDir, { recursive: true })
  await expect(read(0), "a cut that refused every call").rejects.toThrow("is gone")
})
