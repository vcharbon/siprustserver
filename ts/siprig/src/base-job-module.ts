/**
 * The session module of the jobs (`job-module.ts`) over the pack `SIPRIG_PACK`
 * names and the workspace `SIPRIG_WORKSPACE` names: the lanes of a session's
 * runs (`base-session-module.ts`), the campaigns of the base's site
 * (`base-campaigns.ts`), the entry points of its jobs (`base-launcher.ts`) and
 * the store `DATABASE_URL` names.
 */
import type { NodeServices } from "@effect/platform-node"
import { lanesOf } from "@sip/campaign-runner/lanes"
import type { LaneView } from "@sip/rig"
import { SchemaState, StoreBinding } from "@sip/store"
import * as Client from "@sip/store/client"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import { definedOf } from "./base-campaigns.ts"
import { layerOf } from "./base-campaign-services.ts"
import { envOf } from "./base-deployment.ts"
import { BaseLauncher } from "./base-launcher.ts"
import { exampleLane, PACK, packed, workspace } from "./base-session-module.ts"
import { CHECKOUT, sessionsOf } from "./base-site-pack.ts"
import { FuzzGenerator } from "./fuzz-generator.ts"
import { type JobPack, jobModuleOf } from "./job-module.ts"

const { env } = process

const sessions = sessionsOf(env)

const JOBS: JobPack<LaneView.View, NodeServices.NodeServices> = {
  catalog: PACK.catalog,
  deploymentOf: PACK.deploymentOf,
  prefix: "",
  campaigns: Effect.flatMap(packed, ({ manifest }) => definedOf(manifest, workspace)),
  unnamed: Effect.map(packed, ({ manifest }) => manifest.name),
  lanesOf: (catalog) => Effect.succeed(lanesOf("", catalog)),
  binaries: FuzzGenerator.binariesOf(env, CHECKOUT),
  sessions,
  store: Layer.unwrap(Effect.map(packed, (pack) =>
    Layer.merge(
      layerOf(SchemaState.guarded(Client.layer).pipe(Layer.provide(StoreBinding.layer)), sessions, { env: envOf(env), checkout: CHECKOUT, pack }),
      BaseLauncher.layerOf(CHECKOUT, pack)
    ))),
  services: PACK.services
}

export const sessionModule = jobModuleOf(JOBS, { fuzzed: exampleLane, campaign: { files: ["cases.ts"], lane: exampleLane } })
