/**
 * The base's campaign run for a pack that ships no run verb of its own: every
 * cell its case sources yield (`base-campaign-cells.ts`), on the lanes the
 * run names (every one where it names none) among the workspace's where one
 * is named, in place of the pack's, else among the pack's own (`[modules]
 * lanes`, else the `lanes/` of its directory) ({@link catalogOf}), the
 * built-in simulated lane always among them, through the runner's phases
 * (`@sip/campaign-runner`) under the base's campaign pack and lane hosting.
 * It runs as a campaign job (the row it was launched as, else its own),
 * recorded in the store as the campaign it names
 * (`base-campaigns.ts`), else the one named after the pack, one case's
 * cells alone where it names one, recorded under that scope, its collectors those the pack's rig path wires on each
 * lane, at the collection level the run names, its cells selected and
 * scheduled by the tags the workspace's `rig.toml` declares (a cell carrying
 * one stating alone runs with nothing else on its lane), none without a
 * workspace or its `rig.toml`. Nothing is provisioned, so the environment is
 * held (`@sip/campaign-runner` `exclusive.ts`) only by a run with a setup. The
 * operations the run names as its setup are planned over its lanes
 * (`@sip/rig` `Setup.planOf`), a plan the rig refuses refusing the run
 * before its job opens, injected before its cells and healed at its end,
 * each phase an event of its job. A run naming a directory of partial
 * overlays runs each cell on a lane with the one it holds for them merged
 * over its compiled overlay (`@sip/campaign-runner` `overlays`); a name that
 * is no directory refuses the run. A lane naming a lane list of the pack's
 * ready delta classifier classifies its cells' differences by it
 * (`base-deltas.ts`); a lane whose list does not load is held out. A run
 * naming an audio level has each cell it plays in shape mode keep what its
 * listeners heard, the audio of a passing cell removed under `failing`
 * (`@sip/campaign-runner` `kept-audio`). The exit
 * code is the runner's: 0 every
 * cell passed, 1 one failed, 2 one errored or a phase did not run.
 */
import { asJob, progressOf } from "@sip/campaign-runner/job"
import { closedOnExit, exitCodeOf, loadOf, stamp } from "@sip/campaign-runner/command"
import { exclusively } from "@sip/campaign-runner/exclusive"
import type * as KeptAudio from "@sip/campaign-runner/kept-audio"
import { lanesIn, lanesOf, resolve } from "@sip/campaign-runner/lanes"
import { phases } from "@sip/campaign-runner/phases"
import * as Record from "@sip/campaign-runner/record"
import { run as runPhases, PhaseFailed } from "@sip/campaign-runner/run"
import { type Only, scopeOf } from "@sip/campaign-runner/scope"
import { recordOf, type Tagging } from "@sip/campaign-runner/selection"
import { sinkOf } from "@sip/campaign-runner/setup-phase"
import { Collectors, LaneHosting, Locks, Provenance, ReplayIdentity } from "@sip/corpus"
import { LaneCatalog, type LaneView, ManifestFile, Setup } from "@sip/rig"
import * as Pack from "@sip/rig/pack"
import { CampaignRuns, JobEvents, Jobs, Sessions } from "@sip/store"
import * as Arr from "effect/Array"
import * as Console from "effect/Console"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Result from "effect/Result"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import * as path from "node:path"
import { compile, selectionOf } from "./base-campaign-cells.ts"
import { CAMPAIGN, REPORT } from "./base-campaign-pack.ts"
import { deploymentOf, hostingOf, readingOf } from "./base-lane-hosting.ts"
import { declaredOf } from "./base-workspace.ts"

/** What a base campaign run is asked. */
export interface Options {
  /** The pack's directory, absolute. */
  readonly pack: string
  /** The workspace's root: its lane and part files, and its plug-ins after the pack's; none where undefined. */
  readonly workspace: string | undefined
  /** The lanes to run on, comma-separated; every lane of the pack where undefined. */
  readonly lanes: string | undefined
  /** The run's directory; a stamped one under `runs` where undefined. */
  readonly out: string | undefined
  /** Where runs are written. */
  readonly runs: string
  readonly junit: string | undefined
  /** The campaign job row the run closes; its own where undefined. */
  readonly job: number | undefined
  /** The environment the run is recorded under, and held under its name where the run changes it. */
  readonly env: string
  /** The site the report's links point at; no link where undefined. */
  readonly site: string | undefined
  /** The replay binary a simulated cell runs, and a hosted lane's batch process. */
  readonly replay: string
  /** The B2BUA runner a managed hosted lane stands. */
  readonly runner: string
  /** The `pivot-schema` binary the compile's lint runs. */
  readonly pivotSchema: string
  /** The collection level the run names; the default where undefined. */
  readonly collection: string | undefined
  /** The operations of the rig path the run injects after provisioning, in order, and heals in reverse at its end (`@sip/rig` `Setup`). */
  readonly setup: ReadonlyArray<string>
  /** The case source modules the run reads, paths in the pack; every one its manifest names where undefined. */
  readonly sources?: ReadonlyArray<string> | undefined
  /** The directory of the partial overlays of its cells, by lane (`@sip/campaign-runner` `overlays`); none where undefined. */
  readonly overlays?: string | undefined
  /** The audio its shape-mode cells keep of what their listeners heard (`@sip/campaign-runner` `kept-audio`); none where undefined. */
  readonly audio?: KeptAudio.Level | undefined
  /** The campaign the run is recorded under; the pack's name where undefined. */
  readonly campaign?: string | undefined
  /** The one case (and sub-case) whose cells the run keeps; every cell where null or undefined. */
  readonly only?: Only | null | undefined
  /** The tags the run takes on the lanes that exclude them. */
  readonly allow?: ReadonlyArray<string> | undefined
}

/** What a refusal of the run's setup names as where the setup was stated. */
const SETUP_STATED_BY = "the run's setup"

/** The pack manifest at `pack`, or why it is refused. */
export const manifestOf = (pack: string) =>
  Effect.gen(function*() {
    const file = path.join(pack, Pack.FILE)
    const text = yield* (yield* FileSystem.FileSystem).readFileString(file).pipe(
      Effect.mapError(() => `${file}: a pack holds ${Pack.FILE} at its root`)
    )
    return yield* Effect.fromResult(Result.mapError(Pack.parse(file, text), (refusal) => refusal.message))
  })

/** Whether `dir` is a directory. */
const isDirectory = (dir: string) =>
  Effect.flatMap(FileSystem.FileSystem, (fs) =>
    fs.stat(dir).pipe(
      Effect.map((info) => info.type === "Directory"),
      Effect.orElseSucceed(() => false)
    ))

/** The root the pack's lane and part files are under: the parent of its `[modules] lanes`, else its own directory. */
export const lanesRootOf = (pack: string, manifest: Pack.Pack): string =>
  manifest.modules?.lanes === undefined ? pack : path.dirname(path.resolve(pack, manifest.modules.lanes))

/**
 * The lanes a run of the pack at `pack` reads, as the base reads them: the
 * named workspace's lane and part files in place of the pack's, which are its
 * default ones (ADR-0060 appendix §16), so none of the pack's is read beside
 * a workspace, which states its lanes or none; else the pack's own.
 */
export const catalogOf = (pack: string, manifest: Pack.Pack, workspace: string | undefined) =>
  LaneCatalog.load(readingOf(pack), LaneCatalog.dirsUnder(workspace ?? lanesRootOf(pack, manifest))).pipe(
    Effect.flatMap((catalog) => listedOf(catalog, listsOf(pack, manifest)))
  )

/** The directory of the pack's delta lists, `undefined` where it names none. */
export const listsOf = (pack: string, manifest: Pack.Pack): string | undefined =>
  manifest.deltas === undefined ? undefined : path.resolve(pack, manifest.deltas.lists)

/** `catalog` with each lane whose delta list does not load from `lists` held out. */
const listedOf = <V extends LaneView.View>(catalog: LaneCatalog.Catalog<V>, lists: string | undefined) =>
  Effect.gen(function*() {
    if (catalog.lanes.every((lane) => lane.differences?.deltaList === undefined)) return catalog
    const { deltasOf } = yield* Effect.promise(() => import("./base-deltas.ts"))
    const lanes: Array<V> = []
    const unloaded = [...catalog.unloaded]
    for (const lane of catalog.lanes) {
      const { file } = lane.loaded
      const read = yield* Effect.result(deltasOf(lists, [{ lane: lane.id, file, list: lane.differences?.deltaList }]))
      if (Result.isSuccess(read)) lanes.push(lane)
      else unloaded.push({ id: lane.id, file, refusal: ManifestFile.refuse([file], read.failure) })
    }
    return { ...catalog, lanes, unloaded }
  })

/** A warning for each lane `catalog` holds out, which a run of every lane leaves out. */
export const sayLeftOut = (catalog: LaneCatalog.Catalog) =>
  Effect.forEach(catalog.unloaded, (lane) => Console.warn(`warning: left out the lane ${lane.id}: ${lane.refusal.message}`), { discard: true })

/** What each compiled case says of itself, by ref: its title. */
const aboutOf = (selection: Effect.Success<ReturnType<typeof selectionOf>>) =>
  Object.fromEntries(selection.selected.flatMap((file) => (file.cells ?? []).map((cell) => [cell.case, { title: cell.title }])))

/** The base campaign run `options` asks for: its exit code, a refusal before it opens said and answered 2. */
export const run = (options: Options) =>
  Effect.gen(function*() {
    const refuse = (reason: string) => Effect.as(Console.error(`${CAMPAIGN.verb}: ${reason}`), 2 as const)
    const manifest = yield* manifestOf(options.pack).pipe(Effect.result)
    if (Result.isFailure(manifest)) return yield* refuse(manifest.failure)
    const declared = yield* declaredOf(options.workspace).pipe(Effect.result)
    if (Result.isFailure(declared)) return yield* refuse(declared.failure)
    const allow = options.allow ?? []
    const tagging: Tagging = { declared: declared.success, allow }
    const catalog = yield* catalogOf(options.pack, manifest.success, options.workspace).pipe(Effect.result)
    if (Result.isFailure(catalog)) return yield* refuse(catalog.failure.message)
    const named = options.lanes === undefined ? lanesOf("", catalog.success) : lanesIn("", options.lanes, catalog.success)
    if (typeof named === "string") return yield* refuse(named)
    if (options.lanes === undefined) yield* sayLeftOut(catalog.success)
    if (!Arr.isReadonlyArrayNonEmpty(named)) return yield* refuse("the pack states no lane")
    const lanes = named
    const selection = yield* selectionOf(options.pack, options.sources).pipe(Effect.result)
    if (Result.isFailure(selection)) return yield* refuse(selection.failure.message)
    if (options.overlays !== undefined && !(yield* isDirectory(options.overlays))) {
      return yield* refuse(`${options.overlays}: the run's partial overlays are no directory`)
    }
    const capture = options.campaign ?? manifest.success.name
    const only = options.only ?? null
    const scope = scopeOf("", only, false)
    const root = path.resolve(options.out ?? path.join(options.runs, `${stamp()}-${options.env}`))
    const picked = lanes.map((lane) => LaneCatalog.find(catalog.success, resolve("", catalog.success, lane))!)
    const lists = listsOf(options.pack, manifest.success)
    const { deltasOf } = yield* Effect.promise(() => import("./base-deltas.ts"))
    const deltas = yield* deltasOf(
      lists,
      picked.map((view, at) => ({ lane: lanes[at]!, file: view.loaded.file, list: view.differences?.deltaList }))
    ).pipe(Effect.result)
    if (Result.isFailure(deltas)) return yield* refuse(deltas.failure)
    const campaign = { ...CAMPAIGN, deltasOf: (lane: string) => deltas.success.get(lane) }
    const setup = Setup.planOf(
      catalog.success.rig,
      SETUP_STATED_BY,
      options.setup,
      picked.map((lane) => lane.loaded),
      path.join(root, "operations")
    )
    if (Result.isFailure(setup)) return yield* refuse(setup.failure.message)
    const jobs = yield* Jobs.Service
    const events = yield* JobEvents.Service
    const store = yield* CampaignRuns.Service
    const sessions = yield* Sessions.Service
    const sql = yield* SqlClient
    yield* Console.log(`${CAMPAIGN.verb} of ${capture} in ${options.env} on ${lanes.join(", ")}: ${root}`)
    const launch = { capture, lanes, case: only?.ref ?? null, subcase: only?.subcase ?? null, rebuild: false, allow }
    const body = (job: number | undefined) =>
      Effect.gen(function*() {
        const record = yield* Record.open(store, lanes, {
          capture,
          columns: { target: {} },
          sessions: sessions.dir,
          dir: root,
          seed: null,
          scope,
          selection: recordOf(tagging, picked, false),
          provenance: yield* Provenance.current,
          ...(job === undefined ? {} : { jobId: job }),
          identity: (lane) => ReplayIdentity.current(lane, loadOf(LaneCatalog.find(catalog.success, lane)!)),
          idOf: (lane) => resolve("", catalog.success, lane)
        }).pipe(Effect.mapError((e) => new Error(`the store refused the run: ${String(e)}`)))
        const hosting = hostingOf(options.replay, options.audio)
        const ran = phases({ campaign, hosting, report: REPORT, store: Effect.succeed(store) }, {
          catalog: catalog.success,
          routing: "",
          quick: false,
          individually: false,
          scope,
          coverage: false,
          force: false,
          tagging,
          root,
          junit: options.junit === undefined ? undefined : path.resolve(options.junit),
          site: options.site,
          record,
          setup: { instances: setup.success, sink: sinkOf(job === undefined ? undefined : { id: job, events }) },
          overlays: options.overlays === undefined ? undefined : path.resolve(options.overlays),
          audio: options.audio,
          ...(job === undefined ? {} : { progress: progressOf(jobs, job) })
        }, {
          environment: (watch) =>
            setup.success.length === 0 ? Effect.void : exclusively(CAMPAIGN, options.env, { patience: { waitMs: Locks.DEFAULT_WAIT_MS }, ...(watch === undefined ? {} : { watch }) }).pipe(
              Effect.provideService(SqlClient, sql),
              Effect.mapError((e) => new PhaseFailed({ phase: "environment", reason: e.message }))
            ),
          environmentFree: [],
          provision: Effect.void,
          compile: Effect.tap(
            compile(selection.success, path.join(root, "cells"), options.pivotSchema, declared.success, only),
            () => store.describe(record.id, aboutOf(selection.success)).pipe(
              Effect.mapError((e) => new PhaseFailed({ phase: "compile", reason: `record the cases: ${String(e)}` }))
            )
          ),
          laneKept: () => Effect.void,
          ported: Effect.succeed([]),
          laneUnrunnable: () => undefined,
          targetUnrunnable: () => undefined
        })
        return yield* closedOnExit(store, record, runPhases(lanes, ran, CAMPAIGN.own))
      })
    const program = asJob(CAMPAIGN.verb, options.job, { launch, createdBy: options.env }, body)
    return yield* exitCodeOf(CAMPAIGN.verb, program).pipe(
      Effect.provide(Collectors.layerOf(catalog.success.rig, catalog.success.lanes.map((lane) => lane.loaded))),
      Effect.provide(LaneHosting.layerWith(deploymentOf(catalog.success, { replay: options.replay, runner: options.runner }))),
      Effect.provideService(Collectors.Level, options.collection)
    )
  })

export * as BaseCampaign from "./base-campaign.ts"
