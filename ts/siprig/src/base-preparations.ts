/**
 * What the preparers of the pack's lanes wrote for the batch a capture replay
 * runs (`@sip/rig` `PreparerRun`), as the base's cell host reads it per cell:
 * by the directory the cell's case is materialised in, its partial run
 * overlay and why it is not runnable on its lane. A lane's preparation
 * replaces what an earlier batch's stated of the same cells; a sweep runs its
 * batches one after the other. A lane whose preparer `routes` has
 * `scripted-routing` on a capture replay, so the site's Pcaps page fits a
 * capture to it.
 */
import { LaneHosting } from "@sip/corpus"
import { Capability, LaneCatalog, Preparer, PreparerRun, RigPath } from "@sip/rig"
import * as Effect from "effect/Effect"

/** What a batch's preparer stated of one cell. */
export interface Stated {
  readonly overlay?: Readonly<Record<string, unknown>>
  readonly unrunnable?: string
}

/** The cells' preparations, by case directory. */
export interface Preparations {
  readonly of: (caseDir: string) => Stated | undefined
}

/** None: a deployment whose lanes no preparer is wired on. */
export const NONE: Preparations = { of: () => undefined }

/** The preparer wired on each lane of `catalog` that has one, by lane id, or why a lane has several. */
export const wiredOf = (catalog: LaneCatalog.Catalog, preparers: ReadonlyMap<string, RigPath.Defined<Preparer.Preparer>>) => {
  const wired = new Map<string, RigPath.Defined<Preparer.Preparer>>()
  for (const view of catalog.lanes) {
    const on = Preparer.wiredOn(preparers, view.loaded)
    if ("refused" in on) return { refused: on.refused } as const
    if (on.wired !== undefined) wired.set(view.id, on.wired)
  }
  return { wired } as const
}

/** `catalog` as a capture replay reads it: a lane whose wired preparer `routes` has `scripted-routing`, every other lane as it stands. */
export const routedOf = (catalog: LaneCatalog.Catalog, wired: ReadonlyMap<string, RigPath.Defined<Preparer.Preparer>>): LaneCatalog.Catalog => ({
  ...catalog,
  lanes: catalog.lanes.map((view) =>
    wired.get(view.id)?.manifest.routes === true
      ? { ...view, capabilities: new Set([...view.capabilities, Capability.BASE.scriptedRouting]) }
      : view
  )
})

/** The lanes `catalog` holds over the preparers along `roots`, as a capture replay reads them ({@link routedOf}), or why they do not load. */
export const replayCatalogOf = (catalog: LaneCatalog.Catalog, roots: RigPath.Roots) =>
  Effect.gen(function*() {
    const preparers = yield* Effect.mapError(RigPath.loadPreparers(roots), (refused) => new Error(refused.message))
    const wired = wiredOf(catalog, preparers)
    if ("refused" in wired) return yield* Effect.fail(new Error(wired.refused))
    return { catalog: routedOf(catalog, wired.wired), wired: wired.wired }
  })

/**
 * The preparations of `wired`'s lanes, and how a batch on one is prepared:
 * its preparer run over the batch's cells under `under` with the batch's
 * params, what it stated kept for each cell, the variables it wrote returned;
 * nothing on a lane with no preparer, where a batch stating a param is
 * refused. A preparer that fails refuses the batch, naming why.
 */
export const preparationsOf = (catalog: LaneCatalog.Catalog, wired: ReadonlyMap<string, RigPath.Defined<Preparer.Preparer>>) => {
  const stated = new Map<string, Stated>()
  const prepare: NonNullable<LaneHosting.Interface["prepare"]> = (lane, batch) =>
    Effect.gen(function*() {
      const preparer = wired.get(lane)
      const found = LaneCatalog.find(catalog, lane)
      const params = batch.params ?? {}
      if (preparer === undefined || found === undefined) {
        if (Object.keys(params).length === 0) return undefined
        return yield* new LaneHosting.LaneUnready({
          lane,
          detail: `no preparer is wired on it, so the parameters ${Object.keys(params).join(", ")} go to none`
        })
      }
      for (const cell of batch.cells) stated.delete(cell.case)
      const prepared = yield* PreparerRun.prepare({ preparer, lane: found.loaded, cells: batch.cells, dir: batch.under, params }).pipe(
        Effect.mapError((failed) => new LaneHosting.LaneUnready({ lane, detail: failed.message }))
      )
      for (const cell of batch.cells) {
        const overlay = prepared.overlays.get(cell.id)
        const unrunnable = prepared.unrunnable.get(cell.id)
        if (overlay !== undefined || unrunnable !== undefined) {
          stated.set(cell.case, { ...(overlay === undefined ? {} : { overlay }), ...(unrunnable === undefined ? {} : { unrunnable }) })
        }
      }
      return prepared.variables
    })
  return { preparations: { of: (caseDir: string) => stated.get(caseDir) } satisfies Preparations, prepare }
}

export * as BasePreparations from "./base-preparations.ts"
