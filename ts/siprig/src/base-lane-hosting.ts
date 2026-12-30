/**
 * The base's lanes for a pack that registers no system of its own: the lane
 * catalog over the pack's lane files read as the base reads them, and the
 * hosting of a campaign batch (`@sip/campaign-runner` `LaneHosting`). The
 * simulated lane, `simulated`, runs each cell as one process of the plain
 * replay binary ({@link replayBinaryOf}): the B2BUA worker routing every call
 * to the cell's egress, its records exported under `call-records`; a
 * simulated lane a pack declares runs each cell as one process of the same
 * binary, the pack's own where it ships one ({@link REPLAY_VARIABLE}), which
 * runs the system it registers under the lane's id. A hosted
 * lane runs on the real clock, its cells in the plain binary's batch
 * process: a managed one against the upstream B2BUA runner it stands, a
 * standing one against a system it neither starts nor stops
 * (`base-hosted-lane.ts`).
 */
import { NodeServices } from "@effect/platform-node"
import type { Cell } from "@sip/campaign-runner/cell"
import type * as KeptAudio from "@sip/campaign-runner/kept-audio"
import type { LaneHosting } from "@sip/campaign-runner/replay"
import { LaneHosting as Orchestrated } from "@sip/corpus"
import { laneOf } from "@sip/lab-host/lane-hosting"
import { LaneCatalog, LaneView } from "@sip/rig"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as path from "node:path"
import { hostedRefusalOf, RUNNER_PART, standBatch, standSut } from "./base-hosted-lane.ts"

/** The simulated lane's id: the plain system's lane name. */
export const SIMULATED = "simulated"

/** The variable naming the replay binary a simulated cell runs, ahead of any other place. */
export const REPLAY_VARIABLE = "REPLAY_BIN"

/** The variable naming the directory of prebuilt binaries, where the image puts the plain binary as `replay`. */
export const BIN_DIR_VARIABLE = "SIPRIG_BIN_DIR"

/**
 * The plain replay binary `env` names: {@link REPLAY_VARIABLE}, else `replay`
 * in the {@link BIN_DIR_VARIABLE} directory, else the release build of
 * `pivot-replay` in `checkout`.
 */
export const replayBinaryOf = (env: NodeJS.ProcessEnv, checkout: string): string => {
  const named = env[REPLAY_VARIABLE]
  if (named !== undefined && named !== "") return path.resolve(named)
  const dir = env[BIN_DIR_VARIABLE]
  if (dir !== undefined && dir !== "") return path.join(path.resolve(dir), "replay")
  return path.join(checkout, "target", "release", "pivot-replay")
}

/**
 * How the base reads the lanes of the pack at `pack`: every lane as its view
 * states it, no timer of an in-process system. It names no in-process line:
 * the plain binary runs its `cleanup` gate where the lane's batch states the
 * runner's metrics (a lane naming the `b2bua-runner` part), and nothing
 * answers `cleanup` on any other lane, so no lane may state it does not make
 * it.
 */
export const readingOf = (pack: string): LaneCatalog.Reading<LaneView.Simulated, LaneView.Hosted, never> => ({
  pack,
  simulatedId: SIMULATED,
  simulatedTimers: {},
  simulated: (lane) => Effect.succeed(lane),
  hosted: (lane) => Effect.succeed(lane)
})

/** The block's `media_judged_by` and `playout_depth_ms` where `byAudio` judges the media by audio; none under packets. */
const judgingOf = (byAudio: LaneView.Hosted["byAudio"]) => {
  if (byAudio === undefined) return {}
  const depth = byAudio.playout_depth_ms === undefined ? {} : { playout_depth_ms: byAudio.playout_depth_ms }
  return { media_judged_by: "audio", ...depth }
}

/**
 * What a hosted lane's endpoints do with the SDP and the media of `cell` on
 * `found` (`pivot-replay` `HostedBlock`): on a lane whose target carries
 * media, every description is rewritten onto the endpoints' own addresses
 * and ports, so that no captured address reaches the system as a media
 * destination, and a cell asking for media plays it in shape mode, keeping
 * what its listeners heard at the run's `audio` level where that is not
 * `none` (`@sip/campaign-runner` `kept-audio.ts`), judged by audio where the
 * lane says so ({@link judgingOf}); on a lane whose target carries none,
 * descriptions ride as stored and no media is played.
 */
export const mediaOf = (found: Pick<LaneView.View, "chain" | "byAudio">, cell: Pick<Cell, "planes">, audio?: KeptAudio.Level) => {
  if (!found.chain.media) return {}
  if (!cell.planes.includes("media")) return { sdp: "rewrite" }
  const kept = audio === undefined || audio === "none" ? {} : { keep_audio: audio }
  return { sdp: "rewrite", media: "shape", ...kept, ...judgingOf(found.byAudio) }
}

/** The block's `called_side` on a hosted lane whose element takes the called side at an address of its own; none on one of one address. */
const calledSideOf = (found: LaneView.Hosted) => {
  const called = LaneView.calledSideApart(found.chain)
  return called === undefined ? {} : { called_side: called }
}

/**
 * Whether the system of `found` routes each call by its own configuration, so
 * that no dial is pinned: a standing lane binding its called endpoints at
 * fixed addresses and naming no `b2bua-runner` part. Its system is not the
 * base's runner, which routes on the pin, started by hand included.
 */
export const routesItself = (found: LaneView.Hosted): boolean =>
  found.sip.lifecycle === "standing" && found.sip.called.kind === "fixed" && !found.loaded.parts.has(RUNNER_PART)

/** The block's `routes_itself`, where the system does ({@link routesItself}); none elsewhere: the dial pins each call to the cell's egress. */
const routingOf = (found: LaneView.Hosted) => (routesItself(found) ? { routes_itself: true } : {})

/**
 * The block of a simulated lane `found`: its name where a pack declares it,
 * so the replay binary runs the system registered under it; where it lays
 * out its fabric, the system's sides there, the called side where its
 * element takes it at an address of its own, and every description
 * rewritten onto the endpoints' own addresses, so that no stored address
 * reaches the system as a media destination, a cell asking for media on a
 * lane whose target carries it playing it on the fabric ({@link mediaOf}).
 */
const simulatedBlockOf = (found: LaneView.Simulated, cell: Pick<Cell, "egress" | "planes">, audio?: KeptAudio.Level) => {
  const named = found.declared === true ? { name: found.id } : {}
  if (found.fabric === undefined) return { kind: SIMULATED, ...named, egress_endpoint: cell.egress }
  const called = LaneView.calledSideApart(found.chain)
  return {
    kind: SIMULATED,
    ...named,
    ingress: found.fabric.ingress,
    ...(called === undefined ? {} : { called_side: called }),
    egress_endpoint: cell.egress,
    sdp: "rewrite",
    ...mediaOf(found, cell, audio)
  }
}

/**
 * The lane block of a cell's run-spec on `found`: the plain system dials the
 * b-leg at the cell's egress endpoint, in process on the simulated lane
 * ({@link simulatedBlockOf}), at the hosted lane's ingress on a hosted one,
 * and the called side where its element takes it at an address of its own,
 * unless the system routes itself ({@link routingOf}), with its SDP and
 * media plane and the audio it keeps at the run's `audio` level
 * ({@link mediaOf}).
 */
export const laneBlockOf = (found: LaneView.View, cell: Pick<Cell, "egress" | "planes">, audio?: KeptAudio.Level) =>
  found.kind === "simulated"
    ? simulatedBlockOf(found, cell, audio)
    : {
      kind: "hosted",
      name: found.id,
      ingress: found.sip.ingress,
      ...calledSideOf(found),
      egress_endpoint: cell.egress,
      ...routingOf(found),
      ...mediaOf(found, cell, audio)
    }

/** Why the base does not drive `found`, or null. */
export const refusalOf = (found: LaneView.View): string | null => (found.kind === "simulated" ? null : hostedRefusalOf(found))

/** The replay binary at `binary` made ready: it exists as a file, or the run is told which variable names another. */
const readyOf = (binary: string) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    const info = yield* fs.stat(binary).pipe(Effect.option)
    if (info._tag === "None" || info.value.type !== "File") {
      return yield* Effect.fail(new Error(`no replay binary at ${binary}: build pivot-replay, or name one with ${REPLAY_VARIABLE}`))
    }
    return binary
  })

/** The binaries a campaign's lanes run. */
export interface Binaries {
  /** The plain replay binary. */
  readonly replay: string
  /** The upstream B2BUA runner a managed hosted lane stands. */
  readonly runner: string
}

/**
 * What the lanes of `catalog` are to the orchestrator (`@sip/corpus`
 * `LaneHosting`): the simulated lane builds its system in each cell's process
 * (`NEUTRAL_LANE`); a hosted lane is what its SIP target states
 * (`@sip/lab-host` `laneOf`), its batch process the replay binary's, its
 * system the B2BUA runner, a lane the base cannot host refused before it is
 * driven.
 */
export const deploymentOf = (catalog: LaneCatalog.Catalog, binaries: Binaries): Orchestrated.Interface => {
  const ids = catalog.lanes.map((lane) => lane.id)
  const stated = (lane: string) => {
    const found = catalog.lanes.find((one) => one.id === lane)
    return found === undefined ? Effect.fail(new Orchestrated.LaneUnstated({ lane, known: ids, leftOut: LaneCatalog.unloadedRefusal(catalog, lane) })) : Effect.succeed(found)
  }
  const unready = (lane: string) => (cause: unknown) =>
    new Orchestrated.LaneUnready({ lane, detail: cause instanceof Error ? cause.message : String(cause) })
  return {
    lanes: ids,
    lane: (lane) => Effect.map(stated(lane), laneOf),
    standBatch: (lane, request) =>
      Effect.flatMap(stated(lane), (found) =>
        found.kind === "simulated"
          ? Effect.succeed(undefined)
          : standBatch(binaries.replay, found, request.under).pipe(
            Effect.mapError(unready(lane)),
            Effect.provide(NodeServices.layer)
          )),
    standSut: (lane, under, variables) =>
      Effect.flatMap(stated(lane), (found) =>
        found.kind === "simulated"
          ? Effect.succeed(undefined)
          : standSut(binaries.runner, found, under, variables).pipe(
            Effect.mapError(unready(lane)),
            Effect.provide(NodeServices.layer)
          )),
    preflight: (lane) => Effect.map(stated(lane), refusalOf)
  }
}

/** The base's hosting of a campaign batch, its cells run by the replay binary at `binary`, keeping their audio at `audio`. */
export const hostingOf = (binary: string, audio?: KeptAudio.Level): LaneHosting<Cell, LaneView.View, FileSystem.FileSystem> => ({
  prefix: "",
  needs: [],
  laneBlock: (found, _routing, cell) => laneBlockOf(found, cell, audio),
  provisioned: () => null,
  sutVariables: () => undefined,
  bundled: () => Effect.void,
  ready: () => readyOf(binary),
  command: binary,
  box: () => Effect.succeed({}),
  refusal: (found) => Effect.succeed(refusalOf(found))
})

export * as BaseLaneHosting from "./base-lane-hosting.ts"
