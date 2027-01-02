/**
 * The session module of the base (`run-module.ts`) over the pack `SIPRIG_PACK`
 * names and the workspace `SIPRIG_WORKSPACE` names: its lanes, its hosting and
 * its cells are those of a base campaign run (`base-campaign.ts`).
 */
import { NodeServices } from "@effect/platform-node"
import type { Cell } from "@sip/campaign-runner/cell"
import { Roots } from "@sip/lab-host"
import type { LaneView } from "@sip/rig"
import { importsOf, type OfferedModule } from "@sip/rig/pack"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import * as path from "node:path"
import { COMPILER, pivotSchemaOf } from "./base-campaign-cells.ts"
import { CAMPAIGN } from "./base-campaign-pack.ts"
import { catalogOf, listsOf, manifestOf } from "./base-campaign.ts"
import { deltasOf } from "./base-deltas.ts"
import { runnerBinaryOf } from "./base-hosted-lane.ts"
import { BIN_DIR_VARIABLE, deploymentOf, hostingOf, replayBinaryOf } from "./base-lane-hosting.ts"
import { openCallsAt } from "./base-open-calls.ts"
import { CHECKOUT, LAB } from "./base-site-pack.ts"
import { declaredOf, FORMATS, of as workspaceOf, PACK_VARIABLE, packDirOf } from "./base-workspace.ts"
import { type RunPack, sessionModuleOf } from "./run-module.ts"

const { env } = process

/** The workspace's root; undefined where none is named. */
export const workspace = workspaceOf(env)?.root

/** The pack's directory and its manifest, or why there is none. */
export const packed = Effect.suspend(() => {
  const named = packDirOf(env)
  if (named === undefined) return Effect.fail(`${PACK_VARIABLE} names no pack, so there is no lane`)
  const dir = path.resolve(named)
  return Effect.map(manifestOf(dir), (manifest) => ({ dir, manifest }))
})

const replay = replayBinaryOf(env, CHECKOUT)
const runner = runnerBinaryOf(env, env[BIN_DIR_VARIABLE], CHECKOUT)

/** The modules the pack offers to import by name; none where its manifest does not read. */
const imports = await packed.pipe(
  Effect.map(({ dir, manifest }) => importsOf(dir, manifest)),
  Effect.orElseSucceed((): ReadonlyArray<OfferedModule> => []),
  Effect.provide(NodeServices.layer),
  Effect.runPromise
)

export const PACK: RunPack<Cell, LaneView.View, NodeServices.NodeServices> = {
  catalog: Effect.flatMap(packed, ({ dir, manifest }) => Effect.mapError(catalogOf(dir, manifest, workspace), ({ message }) => message)),
  campaignOf: (lane) =>
    Effect.gen(function*() {
      const { dir, manifest } = yield* packed
      const { file } = lane.loaded
      const deltas = yield* deltasOf(listsOf(dir, manifest), [{ lane: lane.id, file, list: lane.differences?.deltaList }])
      return { ...CAMPAIGN, deltasOf: (id: string) => deltas.get(id) }
    }),
  hostingOf: (audio) => hostingOf(replay, audio),
  deploymentOf: (catalog) => Effect.succeed(deploymentOf(catalog, { replay, runner })),
  routing: "",
  openCalls: openCallsAt,
  compiler: COMPILER,
  declared: Effect.suspend(() => declaredOf(workspace)),
  pivotSchema: Effect.succeed(pivotSchemaOf(env, CHECKOUT)),
  unrunnable: () => undefined,
  formats: FORMATS,
  services: Layer.merge(NodeServices.layer, Roots.layer(LAB)),
  imports
}

/** The lanes on the real clock, the pack's or the workspace's; none where none reads. */
const hosted = await PACK.catalog.pipe(
  Effect.map(({ lanes }) => lanes.filter(({ kind }) => kind === "hosted")),
  Effect.orElseSucceed((): ReadonlyArray<LaneView.View> => []),
  Effect.provide(NodeServices.layer),
  Effect.runPromise
)

/** The lane the examples name: the first on the real clock, the reference pack's where there is none. */
export const exampleLane = hosted[0]?.id ?? "reference"

export const sessionModule = sessionModuleOf(PACK, { lane: "simulated", other: exampleLane, audio: hosted.find(({ chain }) => chain.media)?.id })
