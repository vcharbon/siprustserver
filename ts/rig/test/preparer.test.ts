/**
 * The preparer manifest and what a preparer's run reads of its output
 * (`preparer.ts`, `preparer-run.ts`): a manifest needing no part kind is
 * refused; a preparer is wired on a lane naming every part kind it needs,
 * one per lane at most; `runner.env` holds one `NAME=value` a line; a batch
 * two of whose cells share an id is refused before `prepare` runs, naming
 * both case directories; a file of `overlays/` or `unrunnable/` naming no
 * cell of the batch fails it.
 */
import * as Effect from "effect/Effect"
import * as Result from "effect/Result"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import type * as Lanes from "../src/lanes.js"
import * as Preparer from "../src/preparer.js"
import { type Cell, prepare, variablesOf } from "../src/preparer-run.js"
import { laneOf } from "./operations.js"
import { tree } from "./tree.js"

const made: Array<string> = []
afterAll(() => {
  for (const dir of made) fs.rmSync(dir, { recursive: true, force: true })
})

const manifest = (name: string, needs: ReadonlyArray<string>) =>
  [`schema = "preparer.v1"`, `name = "${name}"`, `needs = [${needs.map((kind) => `"${kind}"`).join(", ")}]`, `[run]`, `prepare = "./prepare"`, ``]
    .join("\n")

const parsed = (name: string, needs: ReadonlyArray<string>) => Preparer.parse(`preparers/${name}/preparer.toml`, manifest(name, needs))

const defined = (name: string, needs: ReadonlyArray<string>) => ({ name, manifest: Result.getOrThrow(parsed(name, needs)) })

/** A lane naming parts of `kinds`. */
const laneNaming = (kinds: ReadonlyArray<string>) => ({ id: "edge", parts: new Map(kinds.map((kind) => [kind, {}])) }) as unknown as Lanes.Loaded

/**
 * The preparer `config` in a directory of its own, its `prepare` the shell lines `lines`, run
 * over `cells` of the lane `edge`: its failure's message or what it prepared, and its batch's
 * directory.
 */
const preparedBy = async (lines: ReadonlyArray<string>, cells: ReadonlyArray<Cell>) => {
  const dir = tree({ "preparer.toml": manifest("config", ["runner"]), prepare: { text: ["#!/bin/sh", "set -e", ...lines, ""].join("\n"), executable: true } })
  made.push(dir)
  const preparer = { name: "config", file: path.join(dir, "preparer.toml"), dir, level: "workspace" as const, manifest: Result.getOrThrow(parsed("config", ["runner"])) }
  const batch = path.join(dir, "batch")
  const run = await Effect.runPromise(Effect.result(prepare({ preparer, lane: laneOf("edge"), cells, dir: batch })))
  return { batch, said: Result.isFailure(run) ? { failed: run.failure.message } : { prepared: run.success } }
}

const CELLS: ReadonlyArray<Cell> = [{ id: "capture-x-1", case: "/content/h1/capture-x-1" }, { id: "capture-x-2", case: "/content/h2/capture-x-2" }]

describe("a preparer", () => {
  it("is refused where it needs no part kind", () => {
    expect(Result.isFailure(parsed("none", []))).toBe(true)
    expect(Preparer.prepareMsOf(Result.getOrThrow(parsed("one", ["runner"])))).toBe(120_000)
  })

  it("is wired on a lane naming every part kind it needs, one per lane at most", () => {
    const preparers = new Map([["config", defined("config", ["runner", "log"])], ["relay", defined("relay", ["relay"])]])
    expect(Preparer.wiredOn(preparers, laneNaming(["runner", "log"]))).toEqual({ wired: preparers.get("config") })
    expect(Preparer.wiredOn(preparers, laneNaming(["runner"]))).toEqual({ wired: undefined })
    expect(Preparer.wiredOn(preparers, laneNaming(["runner", "log", "relay"]))).toEqual({
      refused: "edge: preparers config, relay are each wired on it, a lane takes one at most"
    })
  })

  it("takes a stated parameter its [params] declares a string of, and refuses any other", () => {
    const declaring = Result.getOrThrow(Preparer.parse("preparers/config/preparer.toml", [
      manifest("config", ["runner"]),
      `[params]`,
      `config = ""`,
      `retries = 2`,
      ``
    ].join("\n")))
    expect(Preparer.paramsRefusalOf(declaring, {})).toBeUndefined()
    expect(Preparer.paramsRefusalOf(declaring, { config: "generated.toml" })).toBeUndefined()
    expect(Preparer.paramsRefusalOf(declaring, { config: "generated.toml", confg: "x" })).toBe("confg: the preparer's [params] declares no confg")
    expect(Preparer.paramsRefusalOf(declaring, { retries: "3" })).toBe("retries: the preparer's [params] states a number, a stated parameter is a string")
    expect(Preparer.paramsRefusalOf(Result.getOrThrow(parsed("bare", ["runner"])), { config: "x" })).toBe("config: the preparer's [params] declares no config")
  })

  it("states the system's variables one NAME=value a line, a blank or comment line aside", () => {
    expect(variablesOf("# the system's file\nCONFIG=/a b=c\n\nLEVEL=\n")).toEqual({ variables: { CONFIG: "/a b=c", LEVEL: "" } })
    expect(variablesOf("CONFIG /a\n")).toEqual({ bad: "CONFIG /a" })
  })

  it("is not run over a batch two of whose cells share an id, the refusal naming both case directories", async () => {
    const shared = [...CELLS, { id: "capture-x-1", case: "/content/h3/capture-x-1" }]
    const { batch, said } = await preparedBy([`touch "$SIPRIG_OUT/../ran"`], shared)
    expect(said).toEqual({
      failed: "preparer config: the cells of /content/h1/capture-x-1 and /content/h3/capture-x-1 share the id capture-x-1: a batch's files name each cell once"
    })
    expect(fs.existsSync(path.join(batch, "ran"))).toBe(false)
  })

  it("fails the batch where a file of overlays/ or unrunnable/ names no cell of it, and reads those naming its cells", async () => {
    for (const kind of ["overlays", "unrunnable"]) {
      const { batch, said } = await preparedBy([`mkdir -p "$SIPRIG_OUT/${kind}"`, `echo '{"reason":"r"}' > "$SIPRIG_OUT/${kind}/capture-y-1.json"`], CELLS)
      expect(said).toEqual({
        failed: `preparer config: what prepare wrote does not read: ${path.join(batch, "out", kind, "capture-y-1.json")} names no cell of the batch`
      })
    }
    const { said: read } = await preparedBy([
      `mkdir -p "$SIPRIG_OUT/overlays" "$SIPRIG_OUT/unrunnable"`,
      `echo '{"call_headers":{}}' > "$SIPRIG_OUT/overlays/capture-x-1.json"`,
      `echo '{"reason":"not-runnable: r"}' > "$SIPRIG_OUT/unrunnable/capture-x-2.json"`
    ], CELLS)
    expect(read).toEqual({
      prepared: {
        variables: {},
        overlays: new Map([["capture-x-1", { call_headers: {} }]]),
        unrunnable: new Map([["capture-x-2", "not-runnable: r"]])
      }
    })
  })
})
