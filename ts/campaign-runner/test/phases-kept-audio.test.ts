/**
 * A run's phases remove the audio its cells keep once the job's collectors
 * answered: under `failing`, a passing cell's files are gone and a failing
 * one's kept; under `all`, both are kept. The job here wires no collector, so
 * the phase is the replays' results as they came.
 */
import { NodeServices } from "@effect/platform-node"
import { Collectors } from "@sip/corpus"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import type { Cell, CellResult } from "../src/cell.js"
import type { Level } from "../src/kept-audio.js"
import { type Filled, type Options, type Packs, phases } from "../src/phases.js"

const root = fs.mkdtempSync(path.join(os.tmpdir(), "runner-phases-audio-"))
afterAll(() => fs.rmSync(root, { recursive: true, force: true }))

/** A bundle `name` holding `media.json` and the kept audio of one stream. */
const bundle = (name: string): string => {
  const dir = path.join(root, name)
  fs.mkdirSync(path.join(dir, "media"), { recursive: true })
  fs.writeFileSync(path.join(dir, "media.json"), "{}")
  fs.writeFileSync(path.join(dir, "media", "stream-0.wav"), "RIFF")
  return dir
}

const result = (status: CellResult["status"], kept: string): CellResult<Cell> =>
  ({
    status,
    cell: { id: path.basename(kept), ref: `cases/${path.basename(kept)}`, subcase: "s" },
    message: status === "pass" ? "" : status,
    checks: [],
    bundle: kept
  }) as unknown as CellResult<Cell>

/** A deployment that wires no collector. */
const noCollectors = Layer.succeed(Collectors.Service, {
  batch: () => Effect.succeed([]),
  job: () => Effect.succeed([]),
  unwired: () => Effect.succeed([]),
  onDemand: () => Effect.die("no on-demand run"),
  onDemandOn: () => Effect.succeed([])
})

/** The job's collectors phase of a run at `level` around replays that came to `results`. */
const collected = (level: Level, results: ReadonlyArray<CellResult<Cell>>) => {
  const packs = { campaign: { own: [], claimsOf: () => ({}) }, hosting: { prefix: "" } } as unknown as Packs<Cell, never, never, never, never>
  const options = { audio: level, root, record: { id: 1, lanes: [], closed: new Map(), labLeftChanged: [] } } as unknown as Options<never>
  const phase = phases(packs, options, {} as Filled<Cell, never, never>).collectors([], Effect.succeed(results))
  const provided = phase.pipe(Effect.provide(Layer.merge(noCollectors, NodeServices.layer)))
  return Effect.runPromise(provided as Effect.Effect<unknown>)
}

describe("a run's phases and the audio its cells keep", () => {
  it("under failing remove a passing cell's files once the collectors answered and keep a failing one's", async () => {
    const passed = bundle("failing-passed")
    const failed = bundle("failing-failed")
    await collected("failing", [result("pass", passed), result("failure", failed)])
    expect(fs.readdirSync(passed)).toEqual(["media.json"])
    expect(fs.readdirSync(path.join(failed, "media"))).toEqual(["stream-0.wav"])
  })

  it("under all remove nothing", async () => {
    const passed = bundle("all-passed")
    await collected("all", [result("pass", passed)])
    expect(fs.readdirSync(path.join(passed, "media"))).toEqual(["stream-0.wav"])
  })
})
