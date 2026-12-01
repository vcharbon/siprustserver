/**
 * A run's partial overlays: what a pack states of one cell's run overlay
 * (`PCAP2TEST_PIVOT_V3.md` §4.3) beyond what the runner compiles from the
 * lane, as data. A run naming a directory reads `<dir>/<lane>/<cell id>.json`
 * for each cell it places on a lane (the lane in its short form), and a cell
 * with no such file runs with the compiled overlay alone. A file is a JSON
 * object of the run overlay contract's fields, merged over the compiled
 * overlay ({@link mergedOf}).
 */
import { Bundle } from "@sip/contracts"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as path from "node:path"
import type { Cell, Lane } from "./cell.js"

/** A JSON object's members by name. */
export type Members = Readonly<Record<string, unknown>>

const isMembers = (value: unknown): value is Members =>
  typeof value === "object" && value !== null && !Array.isArray(value)

/**
 * `partial` merged over `compiled`: where both state an object under one
 * name, the two are merged member by member, at every depth; any other value
 * `partial` states replaces the compiled one; what it leaves out is kept.
 */
export const mergedOf = <T extends Members>(compiled: T, partial: Members): T & Members => {
  const merged: Record<string, unknown> = { ...compiled }
  for (const [name, value] of Object.entries(partial)) {
    const under = merged[name]
    merged[name] = isMembers(under) && isMembers(value) ? mergedOf(under, value) : value
  }
  return merged as T & Members
}

/** Where the partial overlay of `cell` on `lane` is under `dir`. */
export const fileOf = (dir: string, lane: Lane, cell: Pick<Cell, "id">): string => path.join(dir, lane, `${cell.id}.json`)

/**
 * The partial overlay `dir` holds for `cell` on `lane`; none where `dir` is
 * undefined or holds no file for it. A file that does not read, is no JSON
 * object, or states a member the run overlay contract does not, or a value of
 * another shape than its, fails naming the file.
 */
export const partialOf = (dir: string | undefined, lane: Lane, cell: Pick<Cell, "id">) =>
  Effect.gen(function*() {
    if (dir === undefined) return undefined
    const fs = yield* FileSystem.FileSystem
    const file = fileOf(dir, lane, cell)
    const refused = (reason: string) => new Error(`the partial overlay ${file}: ${reason}`)
    if (!(yield* fs.exists(file).pipe(Effect.mapError((e) => refused(e.message))))) return undefined
    const text = yield* fs.readFileString(file).pipe(Effect.mapError((e) => refused(e.message)))
    const partial = yield* Effect.try({ try: () => JSON.parse(text) as unknown, catch: () => refused("not JSON") })
    if (!isMembers(partial)) return yield* Effect.fail(refused("not a JSON object"))
    yield* Effect.try({
      try: () => Bundle.decodeRunOverlaySync(partial),
      catch: (e) => refused(e instanceof Error ? e.message : String(e))
    })
    return partial
  })
