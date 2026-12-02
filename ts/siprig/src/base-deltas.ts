/**
 * The base's classification of a campaign's lanes (ADR-0062, ADR-0060
 * appendix §8): where the pack names the lists of the ready classifier over
 * the generic delta rows (`[deltas] lists`) and a lane its list
 * (`[differences] delta_list`), the list is loaded against the generic rows'
 * ids, a list `<name>.deltas.json` beside the lane's own file standing in for
 * the pack's. A lane naming a list where the pack names none, and a list that
 * does not load, refuse the run before its job opens. A lane naming no list
 * classifies nothing.
 */
import type { Deltas } from "@sip/campaign-runner/deltas"
import { ReadyClassifier } from "@sip/rfc-delta-rules"
import * as Effect from "effect/Effect"
import type * as FileSystem from "effect/FileSystem"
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
 * lists under `lists` (absolute; none where the pack names none); or why the
 * run is refused.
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
        return yield* Effect.fail(`${file}: differences.delta_list names the list ${list}, and the pack names no [deltas] lists`)
      }
      const policy = yield* ReadyClassifier.loadPolicy(list, lists, path.dirname(file)).pipe(
        Effect.mapError((error) => `${file}: differences.delta_list: ${loadRefusalOf(error)}`)
      )
      out.set(lane, { classifierFor: ReadyClassifier.cellClassifierOf(policy), whyOf: (id) => ReadyClassifier.whyOf(id) ?? "" })
    }
    return out
  })

export * as BaseDeltas from "./base-deltas.ts"
