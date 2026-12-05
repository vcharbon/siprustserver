/**
 * The site pack the base's site serves (`base-site-pack.ts`): for the pack
 * `SIPRIG_PACK` names, its manifest's title and the lanes a campaign run of
 * it reads (`base-campaign.ts` `catalogOf`: the workspace's lane and part
 * files where `SIPRIG_WORKSPACE` names one, else the pack's own) as a capture
 * replay reads them (`base-preparations.ts` `replayCatalogOf`), its first
 * lane the default; with no pack named, the title "siprig" and no lane, its
 * rig path the workspace's. A refused manifest, lane catalog or preparer
 * fails it.
 */
import { LaneCatalog, RigPath } from "@sip/rig"
import * as Effect from "effect/Effect"
import { catalogOf, manifestOf } from "./base-campaign.ts"
import { BasePreparations } from "./base-preparations.ts"
import { LAB, packOf } from "./base-site-pack.ts"
import { of as workspaceOf, packDirOf } from "./base-workspace.ts"

/** The base's site pack under `env`, or why the site does not start. */
export const sitePackOf = (env: NodeJS.ProcessEnv) =>
  Effect.gen(function*() {
    const pack = packDirOf(env)
    const workspace = workspaceOf(env)?.root
    if (pack === undefined) {
      const rig = yield* RigPath.load({ pack, workspace })
      return packOf("siprig", { dirs: LaneCatalog.dirsUnder(workspace ?? LAB.checkout), rig, lanes: [], unloaded: [] })
    }
    const manifest = yield* Effect.mapError(manifestOf(pack), (reason) => new Error(reason))
    const stated = yield* Effect.mapError(catalogOf(pack, manifest, workspace), (refusal) => new Error(refusal.message))
    return packOf(manifest.title, (yield* BasePreparations.replayCatalogOf(stated, { pack, workspace })).catalog)
  })
