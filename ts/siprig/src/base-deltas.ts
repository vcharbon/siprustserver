/**
 * The base's classification of a campaign's lanes (ADR-0062, ADR-0060
 * appendix §8): where the pack names the lists of the ready classifier over
 * the generic delta rows (`[deltas] lists`) and a lane its list
 * (`[differences] delta_list`), the list is loaded against the generic rows'
 * ids, a list `<name>.deltas.json` beside the lane's own file standing in for
 * the pack's; the cell's counting line names the file that decided. A lane
 * naming a list where the pack names none, or one that does not load, is held
 * out of the catalog (`base-campaign.ts` `catalogOf`). A lane naming no list
 * classifies nothing.
 */
import type { Deltas } from "@sip/campaign-runner/deltas"
import { ReadyClassifier } from "@sip/rfc-delta-rules"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as path from "node:path"

/** One lane of the run: its name, its own file, and the list its `[differences]` names. */
export interface LaneList {
  readonly lane: string
  readonly file: string
  readonly list: string | undefined
}

/** Why a list did not load, in one line. */
const loadRefusalOf = (error: { readonly _tag: string; readonly file: string; readonly reason?: string }): string =>
  error.reason !== undefined ? `${error.file}: ${error.reason}` : `${error.file}: ${error._tag === "DeltaRules.LaneListMissing" ? "no such list" : "does not read"}`

/**
 * The classification of each lane of `lanes` that names a list, by lane, the
 * lists under `lists` (absolute; none where the pack names none); or why one
 * does not load.
 */
export const deltasOf = (
  lists: string | undefined,
  lanes: ReadonlyArray<LaneList>
): Effect.Effect<ReadonlyMap<string, Deltas>, string, FileSystem.FileSystem> =>
  Effect.gen(function*() {
    const out = new Map<string, Deltas>()
    for (const { lane, file, list } of lanes) {
      if (list === undefined) continue
      if (lists === undefined) {
        return yield* Effect.fail(`differences.delta_list names the list ${list}, and the pack names no [deltas] lists`)
      }
      const policy = yield* ReadyClassifier.loadPolicy(list, lists, path.dirname(file)).pipe(
        Effect.mapError((error) => `differences.delta_list: ${loadRefusalOf(error)}`)
      )
      out.set(lane, {
        classifierFor: ReadyClassifier.cellClassifierOf(policy),
        whyOf: (id) => ReadyClassifier.whyOf(id) ?? "",
        list: yield* listFileOf(list, lists, path.dirname(file))
      })
    }
    return out
  })

/** The file the list `name` loads from: `<beside>/<name>.deltas.json` where it is there, else the pack's `<lists>/<name>.json`. */
const listFileOf = (name: string, lists: string, beside: string) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    const own = path.join(beside, `${name}.deltas.json`)
    return (yield* fs.exists(own).pipe(Effect.orElseSucceed(() => false)))
      ? { file: own, pack: false }
      : { file: path.join(lists, `${name}.json`), pack: true }
  })

export * as BaseDeltas from "./base-deltas.ts"
