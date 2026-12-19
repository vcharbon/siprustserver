/**
 * A run bundle's media as written: its report (`media.json`) and its
 * document's media (`pivot.json`'s `media`, the document the report indexes
 * its streams by). A file absent reads as null; one that does not read says
 * why; nothing is guessed.
 */
import { Effect } from "effect"
import { FileSystem } from "effect/FileSystem"
import * as path from "node:path"

/** The bundle file holding a cell's media report. */
export const MEDIA_FILE = "media.json"

/** The bundle file holding the document a cell replayed. */
export const PIVOT_FILE = "pivot.json"

/** What a bundle directory no longer on disk reads as. */
export const NOT_ON_DISK = "bundle not on disk"

/** A file of the bundle at `dir`, parsed: absent, its value, or why it does not read. */
const jsonIn = (dir: string, file: string) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem
    const at = path.join(dir, file)
    if (!(yield* fs.exists(at).pipe(Effect.orElseSucceed(() => false)))) return { value: null }
    const text = yield* fs.readFileString(at).pipe(Effect.option)
    if (text._tag === "None") return { value: null, problem: `${file}: does not read` }
    try {
      return { value: JSON.parse(text.value) as unknown }
    } catch (error) {
      return { value: null, problem: `${file}: ${error instanceof Error ? error.message : String(error)}` }
    }
  })

const mediaOf = (pivot: unknown): unknown => {
  const media = typeof pivot === "object" && pivot !== null ? (pivot as Record<string, unknown>)["media"] : undefined
  return media === undefined ? null : media
}

/**
 * The bundle at `dir`'s media: its report, its document's media, and why
 * either did not read, or that the directory itself is not there.
 */
export const bundleMedia = (dir: string) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem
    if (!(yield* fs.exists(dir).pipe(Effect.orElseSucceed(() => false)))) {
      return { media: null, pivotMedia: null, problem: NOT_ON_DISK }
    }
    const media = yield* jsonIn(dir, MEDIA_FILE)
    const pivot = yield* jsonIn(dir, PIVOT_FILE)
    const problems = [media.problem, pivot.problem].filter((one) => one !== undefined)
    return {
      media: media.value,
      pivotMedia: mediaOf(pivot.value),
      ...(problems.length === 0 ? {} : { problem: problems.join("; ") })
    }
  })

/**
 * The bundle at `dir`'s report as a run's or a cell's detail carries it,
 * beside the whole `pivot.json` the detail already holds: `media` where the
 * bundle holds one that reads, `mediaProblem` where it holds one that does
 * not; neither key where it holds none.
 */
export const bundleReport = (dir: string) =>
  Effect.map(jsonIn(dir, MEDIA_FILE), (read) => ({
    ...(read.value === null ? {} : { media: read.value }),
    ...(read.problem === undefined ? {} : { mediaProblem: read.problem })
  }))
