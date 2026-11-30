/**
 * The replays of one case the campaign store holds, as a case's page reads
 * them: every cell of every stored campaign's latest runs whose bundle
 * directory bears the case's key (the base's cases name their cells so), with
 * its campaign run, lane, lines and status, and its bundle's media as written
 * (`media.json`, and `pivot.json`'s `media`, the document the report indexes
 * its streams by), newest first. A bundle no longer on disk, or a file that
 * does not read, leaves its media null and says why; nothing is guessed.
 */
import { CampaignResults as Results } from "@sip/store"
import { Effect } from "effect"
import { FileSystem } from "effect/FileSystem"
import * as path from "node:path"
import { type CaseReplay, lineViewOf } from "./api.ts"
import type { CampaignRuns } from "./campaign-runs.ts"
import { runDirOf } from "./run-dirs.ts"

export type Replay = typeof CaseReplay.Type

/** The bundle file holding a cell's media report. */
export const MEDIA_FILE = "media.json"

/** The bundle file holding the document a cell replayed. */
export const PIVOT_FILE = "pivot.json"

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

/** What a bundle directory no longer on disk reads as. */
export const NOT_ON_DISK = "bundle not on disk"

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

/** `dir` with its links resolved, as a run page names its bundle; `dir` itself where it is not on disk. */
export const resolved = (dir: string) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem
    return yield* fs.realPath(dir).pipe(Effect.orElseSucceed(() => dir))
  })

/** Newest first: by campaign run, then by lane run. */
const newestFirst = (a: Replay & { readonly laneRun: number }, b: Replay & { readonly laneRun: number }): number =>
  b.run - a.run || b.laneRun - a.laneRun

/**
 * The replays of the case `caseKey` among `runs` of `campaign`, whose lane
 * runs' bundles sit under `sessionDir`.
 */
export const replaysIn = (
  campaign: string,
  runs: ReadonlyArray<CampaignRuns.Run>,
  sessionDir: string,
  caseKey: string
) =>
  Effect.gen(function*() {
    const replays: Array<Replay & { readonly laneRun: number }> = []
    for (const run of runs) {
      for (const lane of run.lanes) {
        for (const result of lane.results) {
          if (result.cell !== caseKey) continue
          const session = path.basename(lane.bundlePath)
          const dir = yield* resolved(path.join(yield* runDirOf(sessionDir, session), result.cell))
          replays.push({
            campaign,
            run: run.id,
            laneRun: lane.runId,
            lane: lane.lane,
            session,
            dir,
            startedAt: run.startedAt,
            status: Results.statusOf(result),
            lines: result.verifications.map(lineViewOf),
            ...(yield* bundleMedia(dir))
          })
        }
      }
    }
    return replays.sort(newestFirst).map(({ laneRun: _, ...replay }): Replay => replay)
  })
