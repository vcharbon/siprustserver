/**
 * The base's DEPLOYMENT of the corpus route (`@sip/corpus` `deployment/`), for
 * a pack that ships none of its own: the roots of the base's lab, the
 * workspace's where one is named (`@sip/lab-host` `Roots`); the identity a
 * base campaign run is recorded under (`base-campaign-services.ts`
 * `identityOf`), so the store's current population (`siprig-store migrate`)
 * holds its runs; the identity extraction, whose flows documents are the
 * captures' own and never leave the workspace; the base's tools
 * (`base-tools.ts`) and launcher (`base-launcher.ts`); the store `DATABASE_URL`
 * names, guarded against a pending migration. Every other seam is its
 * default.
 */
import { Boxing, CaseLayout, CellHost, Collectors, ExtractionIdentity, LaneHosting, Tracker } from "@sip/corpus"
import { Roots } from "@sip/lab-host"
import type * as Pack from "@sip/rig/pack"
import { Population, SchemaState, StoreBinding } from "@sip/store"
import * as Client from "@sip/store/client"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Layer from "effect/Layer"
import { identityOf } from "./base-campaign-services.ts"
import { BaseLauncher } from "./base-launcher.ts"
import { CHECKOUT, LAB } from "./base-site-pack.ts"
import { BaseTools } from "./base-tools.ts"
import { configOf, layoutOf } from "./base-workspace.ts"

/** Who the deployment serves: the environment runs are recorded under, the pack, and the workspace. */
export interface Served {
  readonly env: string
  readonly pack: { readonly dir: string; readonly manifest: Pack.Pack }
  /** The workspace's root; none where no workspace is named. */
  readonly workspace: string | undefined
}

/** The Call-ID derivation the workspace's `rig.toml` states, `none` where it states none or no workspace is named. */
export const derivationOf = (workspace: string | undefined) =>
  Effect.gen(function*() {
    if (workspace === undefined) return "none" as const
    const layout = layoutOf(workspace)
    if (!(yield* (yield* FileSystem.FileSystem).exists(layout.config).pipe(Effect.orElseSucceed(() => false)))) return "none" as const
    const config = yield* configOf(layout)
    return config.cut?.call_id_derivation ?? "none"
  })

/** The corpus seams the base states for `served`, over `env`'s binaries. */
export const seamsOf = (served: Served, env: NodeJS.ProcessEnv) =>
  Layer.unwrap(
    Effect.map(derivationOf(served.workspace), (derivation) =>
      Layer.mergeAll(
        Roots.layer(LAB),
        identityOf({ env: served.env, checkout: CHECKOUT, pack: served.pack }),
        ExtractionIdentity.layer,
        BaseTools.layerOf(BaseTools.placesOf(env, CHECKOUT, BaseLauncher.TSX, served.workspace, derivation)),
        BaseLauncher.layerOf(CHECKOUT),
        Boxing.layer,
        CaseLayout.layer,
        CellHost.layer,
        Collectors.layer,
        LaneHosting.layer,
        Tracker.layer
      ))
  )

/** The store `DATABASE_URL` names under the store's binding, refused while a migration is pending, and its population. */
export const store = Layer.provideMerge(Population.layer, Layer.provideMerge(SchemaState.guarded(Client.layer), StoreBinding.layer))

/** The whole deployment for `served`: its seams and the store. */
export const layerOf = (served: Served, env: NodeJS.ProcessEnv) => Layer.mergeAll(seamsOf(served, env), store)

export * as BaseDeployment from "./base-deployment.ts"
