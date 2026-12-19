/**
 * The replays of one case the campaign store holds, as a case's page reads
 * them: every cell of every stored campaign's latest runs whose bundle
 * directory bears the case's key (the base's cases name their cells so), with
 * its campaign run, lane, lines and status, and its bundle's media as written
 * (`bundle-media.ts`), newest first. A bundle no longer on disk, or a file
 * that does not read, leaves its media null and says why; nothing is guessed.
 */
import { CampaignResults as Results } from "@sip/store"
import { Effect } from "effect"
import { FileSystem } from "effect/FileSystem"
import * as path from "node:path"
import { type CaseReplay, lineViewOf } from "./api.ts"
import { bundleMedia } from "./bundle-media.ts"
import type { CampaignRuns } from "./campaign-runs.ts"
import { runDirOf } from "./run-dirs.ts"

export type Replay = typeof CaseReplay.Type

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
