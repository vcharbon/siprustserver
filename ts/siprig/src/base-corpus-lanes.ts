/**
 * The base's LANES on the corpus route, for the pack it serves: the lanes a
 * campaign run of the pack reads (`base-campaign.ts` `catalogOf`, the
 * workspace's in place of the pack's), each the orchestrator's as the
 * campaign stands it (`base-lane-hosting.ts` `deploymentOf`: the replay
 * binary's batch process, the B2BUA runner as a managed lane's system), the
 * rig path's collectors wired on them as the campaign wires them, and the
 * base's cell host over them (`base-cell-host.ts`) with the delta list each
 * names (`base-deltas.ts`). A hosted lane binding its called endpoints at
 * fixed addresses takes one replayed cell at a time, whatever pace its file
 * states for a campaign. A lane a preparer of the rig path is wired on
 * (`@sip/rig` `Preparer`) has each batch prepared before its system stands
 * (`base-preparations.ts`); a campaign run reads no preparer. A lane
 * catalog, a delta list or a preparer that does not load, and a lane two
 * preparers are wired on, fail the deployment, naming why.
 */
import { LaneHosting as Orchestrated, Collectors } from "@sip/corpus"
import { LaneCatalog, type LaneView } from "@sip/rig"
import type * as Pack from "@sip/rig/pack"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import * as path from "node:path"
import { catalogOf } from "./base-campaign.ts"
import { BaseCellHost } from "./base-cell-host.ts"
import { deltasOf } from "./base-deltas.ts"
import { BasePreparations } from "./base-preparations.ts"
import { runnerBinaryOf } from "./base-hosted-lane.ts"
import { BIN_DIR_VARIABLE, deploymentOf, replayBinaryOf } from "./base-lane-hosting.ts"

/** The one replayed cell a lane fixing its called addresses takes at a time. */
export const FIXED_CEILING = 1

/** `lane` as a replay takes it on `found`: a lane fixing its called addresses at {@link FIXED_CEILING} cell at a time, any other as deployed. */
export const replayLaneOf = (found: LaneView.View | undefined, lane: Orchestrated.Lane): Orchestrated.Lane =>
  found?.kind === "hosted" && found.sip.called.kind === "fixed"
    ? { ...lane, cellCeiling: Math.min(lane.cellCeiling ?? FIXED_CEILING, FIXED_CEILING) }
    : lane

/** The orchestrator's hosting of `catalog` on a replay, its binaries those `binaries` names, each batch prepared by `prepare` where given. */
export const hostingOf = (
  catalog: LaneCatalog.Catalog,
  binaries: Parameters<typeof deploymentOf>[1],
  prepare?: Orchestrated.Interface["prepare"]
): Orchestrated.Interface => {
  const deployed = deploymentOf(catalog, binaries)
  return {
    ...deployed,
    lane: (id) => Effect.map(deployed.lane(id), (lane) => replayLaneOf(LaneCatalog.find(catalog, id), lane)),
    ...(prepare === undefined ? {} : { prepare })
  }
}

/** The pack the lanes are read off, and the workspace whose lane files stand in for its own. */
export interface Served {
  readonly pack: { readonly dir: string; readonly manifest: Pack.Pack }
  readonly workspace: string | undefined
}

/** The lane hosting, the collectors and the cell host of `served`'s lanes over `env`'s binaries. */
export const layerOf = (served: Served, env: NodeJS.ProcessEnv, checkout: string) =>
  Layer.unwrap(
    Effect.gen(function*() {
      const stated = yield* Effect.mapError(catalogOf(served.pack.dir, served.pack.manifest, served.workspace), (refused) => new Error(refused.message))
      const { catalog, wired } = yield* BasePreparations.replayCatalogOf(stated, { pack: served.pack.dir, workspace: served.workspace })
      const lists = served.pack.manifest.deltas === undefined ? undefined : path.resolve(served.pack.dir, served.pack.manifest.deltas.lists)
      const deltas = yield* Effect.mapError(
        deltasOf(lists, catalog.lanes.map((view) => ({ lane: view.id, file: view.loaded.file, list: view.differences?.deltaList }))),
        (refused) => new Error(refused)
      )
      const { preparations, prepare } = BasePreparations.preparationsOf(catalog, wired)
      const binaries = { replay: replayBinaryOf(env, checkout), runner: runnerBinaryOf(env, env[BIN_DIR_VARIABLE], checkout) }
      return Layer.mergeAll(
        Orchestrated.layerWith(hostingOf(catalog, binaries, wired.size === 0 ? undefined : prepare)),
        Collectors.layerOf(catalog.rig, catalog.lanes.map((lane) => lane.loaded)),
        BaseCellHost.layerOf({ catalog, deltas, preparations })
      )
    })
  )

export * as BaseCorpusLanes from "./base-corpus-lanes.ts"
