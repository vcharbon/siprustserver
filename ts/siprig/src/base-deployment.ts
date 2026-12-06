/**
 * The base's DEPLOYMENT of the corpus route (`@sip/corpus` `deployment/`), for
 * a pack that ships none of its own: the roots of the base's lab, the
 * workspace's where one is named (`@sip/lab-host` `Roots`); the identity a
 * base campaign run is recorded under (`base-campaign-services.ts`
 * `identityOf`), so the store's current population (`siprig-store migrate`)
 * holds its runs; the identity extraction, whose flows documents are the
 * captures' own and never leave the workspace; the base's tools
 * (`base-tools.ts`) and launcher (`base-launcher.ts`); the pack's lanes, their
 * collectors and the cell host a replay runs under (`base-corpus-lanes.ts`);
 * the store `DATABASE_URL` names, guarded against a pending migration. Every
 * other seam is its default.
 */
import {
  Boxing,
  CaseLayout,
  CellHost,
  Collectors,
  Extraction,
  ExtractionIdentity,
  Identity,
  LaneHosting,
  Launcher,
  Tools,
  Tracker
} from "@sip/corpus"
import { Roots } from "@sip/lab-host"
import type * as Pack from "@sip/rig/pack"
import { Population, SchemaState, StoreBinding } from "@sip/store"
import * as Client from "@sip/store/client"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Layer from "effect/Layer"
import * as path from "node:path"
import { manifestOf } from "./base-campaign.ts"
import { identityOf } from "./base-campaign-services.ts"
import { BaseCorpusLanes } from "./base-corpus-lanes.ts"
import { BaseLauncher } from "./base-launcher.ts"
import { CHECKOUT, LAB } from "./base-site-pack.ts"
import { BaseTools } from "./base-tools.ts"
import { configOf, layoutOf, of as workspaceOf, packDirOf } from "./base-workspace.ts"

/** Who the deployment serves: the environment runs are recorded under, the pack, and the workspace. */
export interface Served {
  readonly env: string
  readonly pack: { readonly dir: string; readonly manifest: Pack.Pack }
  /** The workspace's root; none where no workspace is named. */
  readonly workspace: string | undefined
}

/** The environment the base's runs are recorded under: `SIPRIG_ENV`, `siprig` where it names none. */
export const envOf = (env: NodeJS.ProcessEnv): string => env[LAB.variables.environment] || "siprig"

/** Who `env` names to serve: the pack `SIPRIG_PACK` names and the workspace `SIPRIG_WORKSPACE` names; none where it names no pack. */
export const servedOf = (env: NodeJS.ProcessEnv): Effect.Effect<Served | undefined, Error, FileSystem.FileSystem> =>
  Effect.gen(function*() {
    const named = packDirOf(env)
    if (named === undefined) return undefined
    const dir = path.resolve(named)
    const manifest = yield* Effect.mapError(manifestOf(dir), (reason) => new Error(reason))
    return { env: envOf(env), pack: { dir, manifest }, workspace: workspaceOf(env)?.root }
  })

/** The Call-ID derivation the workspace's `rig.toml` states, `none` where it states none or no workspace is named. */
export const derivationOf = (workspace: string | undefined) =>
  Effect.gen(function*() {
    if (workspace === undefined) return "none" as const
    const layout = layoutOf(workspace)
    if (!(yield* (yield* FileSystem.FileSystem).exists(layout.config).pipe(Effect.orElseSucceed(() => false)))) return "none" as const
    const config = yield* configOf(layout)
    return config.cut?.call_id_derivation ?? "none"
  })

/** The corpus seams the base states for `served`, over `env`'s binaries; their defaults where `served` is none. */
export const seamsOrDefaultsOf = (served: Served | undefined, env: NodeJS.ProcessEnv) =>
  served === undefined
    ? Layer.mergeAll(
      Roots.layer(LAB),
      Identity.layer,
      Extraction.layer,
      Tools.layer,
      Launcher.layer,
      Boxing.layer,
      CaseLayout.layer,
      CellHost.layer,
      Collectors.layer,
      LaneHosting.layer,
      Tracker.layer
    )
    : seamsOf(served, env)

/** The corpus seams the base states for `served`, over `env`'s binaries, the pack's lanes' seams `lanes` (`base-corpus-lanes.ts`). */
export const seamsOf = (served: Served, env: NodeJS.ProcessEnv, lanes = BaseCorpusLanes.layerOf(served, env, CHECKOUT)) =>
  Layer.unwrap(
    Effect.map(derivationOf(served.workspace), (derivation) =>
      Layer.mergeAll(
        Roots.layer(LAB),
        identityOf({ env: served.env, checkout: CHECKOUT, pack: served.pack }),
        ExtractionIdentity.layer,
        BaseTools.layerOf(BaseTools.placesOf(env, CHECKOUT, BaseLauncher.TSX, served.workspace, derivation)),
        BaseLauncher.layerOf(CHECKOUT, served.pack),
        lanes,
        Boxing.layer,
        CaseLayout.layer,
        Tracker.layer
      ))
  )

/** The lanes' seams of a deployment whose pack's lanes do not load: their defaults. */
const NO_LANES = Layer.mergeAll(CellHost.layer, Collectors.layer, LaneHosting.layer)

/**
 * The corpus seams the base's site stands on for `served` ({@link seamsOrDefaultsOf}):
 * where the pack's lane catalog, a preparer or a delta list is refused, the
 * lanes' defaults, the refusal said in one line, so the site starts with no
 * lane (`base-site-catalog.ts`) and a job it starts refuses on its own.
 */
export const siteSeamsOf = (served: Served | undefined, env: NodeJS.ProcessEnv) =>
  served === undefined ? seamsOrDefaultsOf(served, env) : seamsOf(
    served,
    env,
    Layer.catch(
      BaseCorpusLanes.layerOf(served, env, CHECKOUT),
      (refused) => Layer.unwrap(Effect.as(Effect.logWarning(`the site's corpus seams run on no lane: ${refused.message}`), NO_LANES))
    )
  )

/** The store `DATABASE_URL` names under the store's binding, refused while a migration is pending, and its population. */
export const store = Layer.provideMerge(Population.layer, Layer.provideMerge(SchemaState.guarded(Client.layer), StoreBinding.layer))

/** The whole deployment for `served`: its seams and the store. */
export const layerOf = (served: Served, env: NodeJS.ProcessEnv) => Layer.mergeAll(seamsOf(served, env), store)

export * as BaseDeployment from "./base-deployment.ts"
