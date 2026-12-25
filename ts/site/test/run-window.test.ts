/** A run's window: its row's bounds and lane, its bundle's file times where the database holds no row. */
import { NodeServices } from "@effect/platform-node"
import { Effect, Layer } from "effect"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { RunWindow } from "../src/run-window.ts"

let bundle = ""
beforeAll(() => {
  bundle = fs.mkdtempSync(path.join(os.tmpdir(), "site-run-window-"))
  fs.writeFileSync(path.join(bundle, "report.json"), "{}")
  fs.utimesSync(path.join(bundle, "report.json"), new Date(5000), new Date(5000))
})
afterAll(() => fs.rmSync(bundle, { recursive: true, force: true }))

const RUN = { started_at: new Date(1000), finished_at: new Date(2000), lane: "hosted", scope: "full" }

/** A `runs` table of one row, id 7, answering only the columns a statement selects. */
const Table = Layer.succeed(
  SqlClient,
  ((text: TemplateStringsArray, id: number) => {
    const columns = /SELECT\s+(.*?)\s+FROM runs WHERE id = $/s.exec(text[0]!)![1]!.split(/,\s*/)
    return Effect.succeed(id === 7 ? [Object.fromEntries(Object.entries(RUN).filter(([name]) => columns.includes(name)))] : [])
  }) as unknown as SqlClient
)

const windowOf = (runId: number | undefined) =>
  Effect.runPromise(
    RunWindow.Service.use((window) => window.of(runId, bundle)).pipe(
      Effect.provide(RunWindow.layer.pipe(Layer.provide(Layer.merge(Table, NodeServices.layer))))
    )
  )

describe("a run's window", () => {
  it("is its row's bounds and lane", async () => {
    expect(await windowOf(7)).toEqual({
      startedAt: "1970-01-01T00:00:01.000Z",
      finishedAt: "1970-01-01T00:00:02.000Z",
      source: "runs row 7",
      lane: "hosted"
    })
  })

  it("is its bundle's file times, naming no lane, where no row is held", async () => {
    const read = await windowOf(8)
    expect(read).toEqual({
      startedAt: "1970-01-01T00:00:05.000Z",
      finishedAt: "1970-01-01T00:00:05.000Z",
      source: "bundle file mtimes"
    })
  })
})
