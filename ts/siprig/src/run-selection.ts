/** Which cells of a session's run its lane takes: the others are skipped, each for a reason, as a campaign skips them. */
import { type Cell, type CellResult, errored, skippedOf } from "@sip/campaign-runner/cell"
import { requestedOn } from "@sip/campaign-runner/claims"
import type { TimerKeys } from "@sip/campaign-runner/timers"
import { skipReasonOf } from "@sip/campaign-runner/phases"
import { Collectors } from "@sip/corpus"
import { CollectorPlan, type LaneCatalog, type LaneView, type RigPath } from "@sip/rig"
import type { Declared } from "@sip/workspace/campaign-tags"
import * as Effect from "effect/Effect"

export interface Taken<C extends Cell> {
  readonly cells: ReadonlyArray<C>
  /** The results of the skipped ones, by id. */
  readonly skipped: ReadonlyMap<string, CellResult<C>>
}

/**
 * The cells of `cells` that `found` runs, each with its claims that no
 * collector of a run there answers. A lane's lists of tags leave out none: the
 * code named each case.
 */
export const takenOn = Effect.fn("RunSelection.takenOn")(function*<C extends Cell, L extends LaneView.View>(
  pack: { readonly timerKeys: TimerKeys; readonly unrunnable: (lane: L, cell: C) => string | undefined },
  catalog: LaneCatalog.Catalog<L>,
  found: L,
  cells: ReadonlyArray<C>,
  declared: Declared
) {
  const batch = yield* (yield* Collectors.Service).batch(found.id, "", "")
  const claimed = cells.flatMap((cell) => cell.notRequested ?? [])
  const answered = new Set([
    ...batch.filter(({ onFailure }) => onFailure !== true).map(({ collector }) => collector.name),
    ...CollectorPlan.notCheckedNamesOn(catalog.rig, found.loaded, claimed)
  ])
  const filled = { laneUnrunnable: pack.unrunnable, targetUnrunnable: () => undefined }
  const options = { force: false, individually: true, tagging: { declared, allow: [] } }
  const skipped = new Map<string, CellResult<C>>()
  const taken: Array<C> = []
  for (const cell of cells) {
    const why = skipReasonOf(filled, pack.timerKeys, options, found, cell)
    if (why === undefined) taken.push(requestedOn(cell, answered))
    else skipped.set(cell.id, skippedOf(errored(found.id, cell, why), why))
  }
  return { cells: taken, skipped } satisfies Taken<C>
})

/** Why nothing on `lane` answers the claim `claim`, and what would. */
export const unansweredOn = (rig: RigPath.RigPath, { id, loaded }: LaneView.View) => (claim: string): string => {
  const defined = rig.collectors.get(claim)
  if (defined === undefined) return `not checked: the pack has no collector named ${claim} to answer it`
  const missing = (defined.manifest.needs ?? []).filter((kind) => !loaded.parts.has(kind))
  return missing.length === 0
    ? `not checked: the collector ${claim} does not answer a claim on ${id}`
    : `not checked: the collector ${claim} answers it on a lane with the part(s) ${missing.join(", ")}, which ${id} has not`
}
