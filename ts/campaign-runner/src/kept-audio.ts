/**
 * The audio a run keeps of its cells (`pivot-replay` `KeepAudio`, a hosted
 * lane block's `keep_audio`): `none`, the default, keeps none; `all` keeps
 * what each listener of every shape-mode cell heard, one WAV file per stream
 * under its bundle's `media/`, named in its `media.json`; `failing` has every
 * cell's replay write them too, a cell's final status being known only once
 * its lane and the job's collectors answered, and then removes the files of
 * every bundle of a cell whose final status passes. The removal leaves each
 * `media.json` as written: a reader takes a file it names and does not find
 * as removed, rather than the runner rewriting the replay's own report.
 */
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as path from "node:path"
import type { Cell, CellResult } from "./cell.js"

/** The levels a run states. */
export const LEVELS = ["none", "failing", "all"] as const

export type Level = (typeof LEVELS)[number]

/** The bundle's directory of kept audio (`pivot-replay` `media::keep::DIR`). */
export const DIR = "media"

/** A file of kept audio: `stream-<index>.wav`. */
const KEPT = /^stream-\d+\.wav$/

/** Whether `stated` is a level. */
export const isLevel = (stated: string): stated is Level => (LEVELS as ReadonlyArray<string>).includes(stated)

/** Every bundle a replay of `result`'s cell wrote: the kept one and each other attempt's. */
const bundlesOf = (result: CellResult<Cell>): ReadonlyArray<string> => [
  ...(result.bundle === undefined ? [] : [result.bundle]),
  ...(result.attempts ?? []).flatMap((attempt) => (attempt.bundle === undefined ? [] : [attempt.bundle]))
]

/** The bundles whose kept audio a run at `level` removes once `results` are final: under `failing`, each of a cell that passes. */
export const prunedOf = (level: Level | undefined, results: ReadonlyArray<CellResult<Cell>>): ReadonlyArray<string> =>
  level !== "failing" ? [] : [...new Set(results.filter((result) => result.status === "pass").flatMap(bundlesOf))]

/** The kept audio of each bundle {@link prunedOf} names removed: its `stream-<index>.wav` files, then its `media/` where nothing else is left. */
export const prune = (level: Level | undefined, results: ReadonlyArray<CellResult<Cell>>) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    for (const bundle of prunedOf(level, results)) {
      const dir = path.join(bundle, DIR)
      const names = yield* fs.readDirectory(dir).pipe(Effect.orElseSucceed((): ReadonlyArray<string> => []))
      for (const name of names.filter((one) => KEPT.test(one))) {
        yield* fs.remove(path.join(dir, name)).pipe(Effect.ignore)
      }
      const left = yield* fs.readDirectory(dir).pipe(Effect.orElseSucceed((): ReadonlyArray<string> => ["?"]))
      if (left.length === 0) yield* fs.remove(dir, { recursive: true }).pipe(Effect.ignore)
    }
  })
