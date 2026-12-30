/**
 * The site pack the base's site serves (`base-site-pack.ts`): for the pack
 * `SIPRIG_PACK` names, its manifest's title and the lanes a campaign run of
 * it reads (`base-campaign.ts` `catalogOf`: the workspace's lane and part
 * files where `SIPRIG_WORKSPACE` names one, else the pack's own) as a capture
 * replay reads them (`base-preparations.ts` `replayCatalogOf`), its first
 * lane the default, the campaigns its manifest and the workspace declare
 * (`base-campaigns.ts`); with no pack named, the title "siprig", no lane and no campaign, its
 * rig path the workspace's. A lane whose files do not read is left out, a refused lane
 * catalog or preparer leaves it no lane, each said in one line; a refused manifest, configuration file or rig path fails it.
 */
import { LaneCatalog, RigPath } from "@sip/rig"
import * as Effect from "effect/Effect"
import { catalogOf, manifestOf } from "./base-campaign.ts"
import { definedOf } from "./base-campaigns.ts"
import { BasePreparations } from "./base-preparations.ts"
import { LAB, packOf } from "./base-site-pack.ts"
import { of as workspaceOf, packDirOf } from "./base-workspace.ts"

/** No lane, over the rig path of `pack` then `workspace`. */
const noLanesOf = (pack: string | undefined, workspace: string | undefined) =>
  Effect.map(RigPath.load({ pack, workspace }), (rig): LaneCatalog.Catalog => ({
    dirs: LaneCatalog.dirsUnder(workspace ?? LAB.checkout),
    rig,
    lanes: [],
    unloaded: []
  }))

/** The base's site pack under `env`, or why the site does not start. */
export const sitePackOf = (env: NodeJS.ProcessEnv) =>
  Effect.gen(function*() {
    const pack = packDirOf(env)
    const workspace = workspaceOf(env)?.root
    if (pack === undefined) return packOf("siprig", yield* noLanesOf(pack, workspace))
    const manifest = yield* Effect.mapError(manifestOf(pack), (reason) => new Error(reason))
    const lanes = yield* Effect.mapError(catalogOf(pack, manifest, workspace), (refusal) => new Error(refusal.message)).pipe(
      Effect.flatMap((stated) => BasePreparations.replayCatalogOf(stated, { pack, workspace })),
      Effect.map((replayed) => replayed.catalog),
      Effect.tap(({ unloaded }) => Effect.forEach(unloaded, (lane) => Effect.logWarning(`the site leaves out the lane ${lane.id}: ${lane.refusal.message}`))),
      Effect.catch((refused) =>
        Effect.andThen(Effect.logWarning(`the site lists no lane: ${refused.message}`), noLanesOf(pack, workspace))
      )
    )
    const defined = definedOf(manifest, workspace)
    return packOf(manifest.title, lanes, yield* Effect.mapError(defined, (reason) => new Error(reason)), defined)
  })
