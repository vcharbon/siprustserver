/**
 * The replay phase of one batch of a lane: every cell's run-spec written under
 * the batch's directory's `specs/`, the run's partial overlay of the cell on
 * the lane merged over the overlay it compiles (`overlays.ts`), its bundle at
 * `<cell id>/` under the lane's
 * run row's bundle (`record.ts`), the cells run under the lane's pacing and
 * their locks (`schedule.ts`), each judged once its lane ended (`judge.ts`),
 * with the planes it exercised there (`planes.ts`), the lines of the checks
 * the lane does not make reading `not-checked`, and handed to `landed`.
 * A lane whose target is a chain of several elements is the phase's failure:
 * the runner runs a chain of one (`lanes.ts` `unbuiltOf`).
 *
 * Every batch runs through the one batch driver (`@sip/corpus`
 * `replay/lane-batch`), its row filed under the run's campaign job, its
 * attempt its own (`batch.ts`); a quick run files none. The simulated lane
 * stands nothing: each cell runs as its own boxed replay process, its SUT
 * in-process. A hosted lane is held by the batch while it uses it
 * (`@sip/corpus` `lane-use.ts`), and the driver stands the lane's batch process
 * with the provisioned block the pack states, then a managed SIP target's
 * worker (with the variables the pack states), feeds it every cell, and judges
 * the cells once the batch's own end gate has charged them; a batch whose end
 * did not run to its end line (its bound, its death) leaves every cell an
 * error, not judged. A lane the box refuses once held (the pack's
 * {@link LaneHosting} `refusal`), or one lacking a capability a campaign
 * needs, is the phase's failure. What the box was like while a batch ran (the
 * runs beside it, a high CPU pressure) is said, and is an informative line of
 * each cell that ended red. A caller that keeps a hosted lane standing lends it
 * ({@link Borrowed}): the batch then takes no lock, stands nothing and stops
 * nothing. A run may be told to stop ({@link Stop}).
 *
 * The rig's batch-scope collectors the deployment wires on the lane
 * (`@sip/corpus` `Collectors`) bracket every batch, the simulated lane's too,
 * and read its cells described off their bundles, each with the claims the
 * pack reads of it; what they answer of a cell joins its judged result before
 * it is handed to `landed`, their attachments listed in its bundle. A close
 * that left the lab changed is the batch's dirty end. On a hosted lane each
 * cell's call runs through the batch's cell-scope collectors, its locks kept
 * while one of them holds them (`schedule.ts`); the simulated lane's clock is
 * simulated, so none runs there and its batch says so of each one wired.
 *
 * A hosted cell asking for operation steps runs them (`cell-steps.ts`): the
 * injects its run asks are performed and healed once it ended, its events
 * the job's; a step whose heals failed twice is the batch's dirty end, and
 * every cell of the batch not started by then is an environment failure, not
 * run ({@link notRunOf}).
 *
 * Each attempt of the lane's cells (`run.ts`) is a batch of its own, under
 * its own directory, each cell's bundle its own (`attempts.ts`).
 */
import { Verification } from "@sip/contracts"
import { type CellCollectors, CollectorPlan, type LaneCatalog, type LaneView } from "@sip/rig"
import { ReplayCli } from "@sip/toolchain"
import { CollectedCells, CollectorIo, Collectors, LaneUse, Locks } from "@sip/corpus"
import * as LaneBatch from "@sip/corpus/replay/lane-batch"
import { JobEvents, Sessions } from "@sip/store"
import * as Clock from "effect/Clock"
import * as Console from "effect/Console"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as path from "node:path"
import type { BatchHost, SutHandle } from "@sip/corpus/replay/batch-protocol"
import { batchDirOf, batchHolderOf, batchNameOf, bundleNameOf } from "./attempts.js"
import { inBatch, unjudgedOf } from "./batch.js"
import * as CaseCheck from "./case-check.js"
import { type Cell, type CellResult, type Lane, withCollected } from "./cell.js"
import * as PlanesLine from "./planes.js"
import { leftChangedOf as stepsLeftChangedOf, stepsOf } from "./cell-steps.js"
import { exec, type Ran } from "./exec.js"
import { judge, unjudgedAtEnd } from "./judge.js"
import { catalogLane, endpointAddresses, pacingOf, refusalOf, timingToleranceOf, unbuiltOf } from "./lanes.js"
import type { CampaignPack } from "./pack.js"
import { type Members, mergedOf, partialOf } from "./overlays.js"
import { plannedOf } from "./planned.js"
import * as Results from "@sip/store/campaign-results"
import { type LaneOutcome, PhaseFailed } from "./run.js"
import { type Alone, type Pacing, schedule } from "./schedule.js"
import { aloneOn } from "./selection.js"
import { sinkOf } from "./setup-phase.js"

/** The memory box of one cell's replay process. */
export const CELL_MEMORY_MAX = "1G"

type HostedOf<L extends LaneView.View> = Extract<L, { readonly kind: "hosted" }>

/**
 * How a pack hosts its lanes for a batch (`L` its lane view, `R` what its
 * replay tool's build needs): its lane ids' prefix, the capabilities a
 * campaign needs of a lane, what a cell's run-spec and a hosted batch state of
 * the lane, what it adds to a cell's bundle before the cell is judged, and the
 * box's replay tool and refusals.
 */
export interface LaneHosting<C extends Cell, L extends LaneView.View, R> {
  readonly prefix: string
  /** The capabilities a lane needs to run a campaign at all. */
  readonly needs: ReadonlyArray<string>
  /** The lane block of `cell`'s run-spec on `found`, its calls routed by the backend at `routing`. */
  readonly laneBlock: (found: L, routing: string, cell: C) => object
  /** The provisioned block a hosted lane's batch process stands with, toward `routing`. */
  readonly provisioned: (found: HostedOf<L>, routing: string) => unknown
  /** The variables a hosted lane's managed SUT is started with; none where it needs none. */
  readonly sutVariables: (found: HostedOf<L>) => Readonly<Record<string, string>> | undefined
  /** What the pack writes into a cell's bundle once its lane's cells ended, before it is judged; it reports its own failure. */
  readonly bundled: (cell: C, bundle: string) => Effect.Effect<void, never, FileSystem.FileSystem>
  /**
   * What the run's lanes `found` run made ready, built where the pack builds
   * it: the replay tool, and the system of each lane the rig stands. A run
   * asks it before it holds anything another waits for; `watch` hears whose
   * build it waits for.
   */
  readonly ready: (found: ReadonlyArray<L>, watch: Locks.Watch | undefined) => Effect.Effect<unknown, Error, R>
  /** The command one simulated-lane cell's replay runs under (`<command> <run-spec>`). */
  readonly command: string
  /** The variables of one cell's replay box sized `memoryMax`. */
  readonly box: (memoryMax: string) => Effect.Effect<Readonly<Record<string, string>>>
  /** Why the box cannot drive `found` now, or null; asked while the lane is held, as it asks whether its addresses are free. */
  readonly refusal: (found: L) => Effect.Effect<string | null, never, FileSystem.FileSystem>
}

export interface Context<C extends Cell = Cell, L extends LaneView.View = LaneView.View> {
  /** The lanes the run reads its lanes off. */
  readonly catalog: LaneCatalog.Catalog<L>
  /** The run's directory. */
  readonly root: string
  /** The lane's run row's bundle: where every cell's bundle is written. */
  readonly bundles: string
  /** The backend the cells' calls are routed by (`host:port`). */
  readonly routing: string
  /** Each cell's result, once judged. */
  readonly landed: (result: CellResult<C>, startedAt: Date) => Effect.Effect<void>
  /** A quick run: the simulated lane only. */
  readonly quick: boolean
  /** The batch's attempt on the lane: 1 for its first, n for its cells' n-th replay. */
  readonly attempt: number
  /** The campaign job the run is, the owner of its batches' rows; none for a quick run. */
  readonly job: number | undefined
  /** Told whom a batch waits for, its lane's holder or a collector lock's, and `undefined` once it waits no more. */
  readonly watch?: Locks.Watch
  /** Run once the batch's calls and collectors ended, before its cells are judged. */
  readonly ended?: Effect.Effect<void>
  /** The directory of the run's partial overlays of its cells, by lane (`overlays.ts`); none where undefined. */
  readonly overlays?: string | undefined
  /** What the hosted lane already stands, its owner's to keep; the batch stands and stops its own where absent. */
  readonly borrowed?: Borrowed | undefined
  /** The cells it runs at once, where fewer than the lane takes. */
  readonly concurrency?: number | undefined
  /** Whether a stop of the run was asked: no call is placed after it, and each cell not ended by then is reported {@link STOPPED}. */
  readonly stop?: Stop | undefined
}

/** A stop that may be asked of a run. */
export interface Stop {
  readonly asked: () => boolean
  /** Resolves once it is. */
  readonly wait: Effect.Effect<void>
}

/** The report of a cell a stop kept from placing its call, or ended in its own process. */
export const STOPPED: ReplayCli.RunReport = {
  outcome: ReplayCli.outcomeOf(5),
  exitCode: 5,
  stdout: "",
  stderr: "stopped: told to stop before it ended"
}

/** What a caller that keeps a hosted lane standing between batches lends each of them. */
export interface Borrowed {
  /** Reads what the box was like since the caller took the lane, which it holds until {@link Context.ended}. */
  readonly box: Effect.Effect<ReadonlyArray<Verification.Verification>>
  /** The batch process, stood on its first use: its stop does nothing and its end is an ask of the gates. */
  readonly host: LaneBatch.StandBatch
  /** The system, likewise. */
  readonly sut: LaneBatch.StandSut
}

/** A cell placed for its batch: its run-spec, its bundle, its locks. */
export interface Placed<C extends Cell = Cell> {
  readonly cell: C
  readonly spec: string
  readonly bundle: string
  readonly locks: ReadonlyArray<string>
  readonly alone?: Alone
}

const failed = (lane: Lane, reason: string) => new PhaseFailed({ phase: `replay ${lane}`, reason })

const message = (cause: unknown): string => (cause instanceof Error ? cause.message : String(cause))

/**
 * The run-spec of `cell` on `found`, its bundle written to `bundle`, its lane
 * block the pack's toward `routing`, its run overlay the one compiled from the
 * lane with `partial` merged over it (`overlays.ts`).
 */
export const runSpecOf = <C extends Cell, L extends LaneView.View>(
  hosting: Pick<LaneHosting<C, L, unknown>, "laneBlock">,
  found: L,
  routing: string,
  cell: C,
  bundle: string,
  partial: Members = {}
) => {
  const addresses = endpointAddresses(found, cell)
  const compiled = {
    timing_tolerance_ms: timingToleranceOf(found),
    ...(Object.keys(addresses).length === 0 ? {} : { endpoint_addresses: addresses })
  }
  return {
    case: cell.dir,
    out_dir: bundle,
    lane: hosting.laneBlock(found, routing, cell),
    run: mergedOf(compiled, partial)
  }
}

/** Each cell's run-spec on `lane` (`found` in the catalog), written. */
const place = <C extends Cell, L extends LaneView.View>(
  hosting: Pick<LaneHosting<C, L, unknown>, "laneBlock">,
  lane: Lane,
  found: L,
  cells: ReadonlyArray<C>,
  context: Context<C, L>
) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    const specs = path.join(batchDirOf(context.root, lane, context.attempt), "specs")
    yield* fs.makeDirectory(specs, { recursive: true })
    const placed: Array<Placed<C>> = []
    for (const cell of cells) {
      const spec = path.join(specs, `${cell.id}.json`)
      const bundle = path.join(context.bundles, bundleNameOf(cell, context.attempt))
      const partial = yield* partialOf(context.overlays, lane, cell)
      const runSpec = runSpecOf(hosting, found, context.routing, cell, bundle, partial)
      yield* fs.writeFileString(spec, `${JSON.stringify(runSpec, null, 2)}\n`)
      const alone = aloneOn(found, cell)
      placed.push({ cell, spec, bundle, locks: cell.locks, ...(alone === undefined ? {} : { alone }) })
    }
    return placed as ReadonlyArray<Placed<C>>
  })

/** What a batch process reports of one cell's replay. */
interface HostReport {
  readonly exitCode: number
  readonly stdout: string
  readonly stderr: string
}

/** How one cell's replay process ended: its exit code and what it said. */
interface Exited {
  readonly code: number
  readonly summary: string
}

/** `p`'s cell as the rig's collectors of its batch on `found` read it, `failed` where its own outcome is a failure or an error. */
const describedOf = <C extends Cell>(
  pack: Pick<CampaignPack<C>, "claimsOf">,
  found: LaneView.View,
  p: Placed<C>,
  attempt: number,
  failed: boolean
): CollectedCells.Described => ({
  id: p.cell.id,
  caseId: Results.caseIdOf(p.cell.ref, p.cell.subcase),
  lane: found.id,
  dir: p.bundle,
  attempt,
  failed,
  claims: pack.claimsOf(p.cell)
})

/** What the check in code of a placed cell's case found, kept with the cell: the check runs once for each attempt. */
const checkedCells = new WeakMap<Placed, ReadonlyArray<Verification.Verification>>()

/** The lines of the check in code of `p`'s case, its cell judged `result` (`case-check.ts`). */
const caseCheckOf = <C extends Cell>(p: Placed<C>, result: CellResult<C>) =>
  Effect.suspend(() => {
    const known = checkedCells.get(p)
    if (known !== undefined && result.status !== "error") return Effect.succeed(known)
    return Effect.tap(CaseCheck.linesOf(result, p.bundle), (lines) => Effect.sync(() => void checkedCells.set(p, lines)))
  })

/**
 * Whether `p`'s cell, its replay ended `exited`, failed or errored as its
 * batch's collectors see it: its judgement as it stands, the differences
 * `found` states held as the result's are, its case's check in code with it,
 * the rig's collectors still to come (`judge.ts`).
 */
const failedOwn = <C extends Cell>(
  pack: Pick<CampaignPack<C>, "typer" | "deltasOf">,
  lane: Lane,
  found: Pick<LaneView.View, "differences">,
  p: Placed<C>,
  exited: Exited
) =>
  Effect.flatMap(
    judge(pack.typer, lane, p.cell, exited.code, exited.summary, p.bundle, found.differences, pack.deltasOf?.(lane)),
    (result) =>
      result.status === "failure" || result.status === "error"
        ? Effect.succeed(true)
        : Effect.map(caseCheckOf(p, result), (lines) => Verification.failing(lines).length > 0)
  )

/**
 * The rig's collectors of the batch (`@sip/corpus` `Collectors`): those the
 * deployment wires on `found`, their directories under the `collectors/` of
 * the batch's holder in the session tree, which holds what they attach to it
 * (`attempts.ts` `batchHolderOf`), their events the run's job's, over
 * `placed`'s cells, each stated failed or not off how its replay ended
 * (`exitedOf`, in `placed`'s order), every one where the batch's end did not
 * judge them (`LaneBatch.failedAtEnd`), with the judges of the batch's
 * exports alone; none where it wires neither. A cell whose id `unrun` holds
 * once the batch ended placed no call and wrote no bundle: none reads it.
 */
export const rigCollectorsOf = <A, C extends Cell>(
  pack: Pick<CampaignPack<C>, "typer" | "deltasOf" | "claimsOf">,
  lane: Lane,
  found: LaneView.View,
  placed: ReadonlyArray<Placed<C>>,
  context: Pick<Context, "root" | "attempt" | "job" | "watch">,
  exitedOf: (value: A) => ReadonlyArray<Exited>,
  unrun: ReadonlySet<string> = new Set()
) =>
  Effect.gen(function*() {
    const sessions = yield* Sessions.Service
    const holder = batchHolderOf({ root: context.root, sessions: sessions.dir, job: context.job }, lane, context.attempt)
    const batch = yield* Effect.flatMap(Collectors.Service, (seam) =>
      Collectors.batchOf(seam, found.id, path.join(holder, "collectors"), holder))
    if (!Collectors.wiresAny(batch)) return {}
    const events = yield* JobEvents.Service
    const planned = placed.map((p) => plannedOf(p.cell, found.id, pack.claimsOf(p.cell)))
    const collectors: LaneBatch.Collectors<A, FileSystem.FileSystem> = {
      instances: CollectorPlan.claimedOf(batch.instances, planned),
      holder,
      options: {
        sink: CollectorIo.sinkOf(context.job === undefined ? undefined : { id: context.job, events }),
        locker: yield* CollectorIo.locker(Locks.DEFAULT_WAIT_MS, context.watch),
        exportJudges: batch.exportJudges,
        planned
      },
      cells: (value, end) =>
        Effect.flatMap(
          Effect.forEach(placed, (p, at) => (end.judged ? failedOwn(pack, lane, found, p, exitedOf(value)[at]!) : Effect.succeed(true))),
          (failed) =>
            CollectedCells.describe(
              placed.flatMap((p, at) => unrun.has(p.cell.id) ? [] : [describedOf(pack, found, p, context.attempt, failed[at]!)]),
              batchNameOf(lane, context.attempt)
            )
        ),
      cell: batch.cell
    }
    return { collectors }
  })

/** `p`'s cell, its replay ended `exited`, as its cell-scope collectors read it once its call ended. */
const describedAlone = <C extends Cell>(
  pack: Pick<CampaignPack<C>, "typer" | "deltasOf" | "claimsOf">,
  lane: Lane,
  found: LaneView.View,
  p: Placed<C>,
  attempt: number,
  exited: Exited
) =>
  Effect.flatMap(
    failedOwn(pack, lane, found, p, exited),
    (failed) => CollectedCells.describe([describedOf(pack, found, p, attempt, failed)], batchNameOf(lane, attempt))
  )

/**
 * The report of a cell its batch does not run since a step left the lab
 * changed (`changed`, as the batch's end states it): an environment failure,
 * no call placed on a lab no longer as the cell expects it.
 */
export const notRunOf = (changed: string): ReplayCli.RunReport => ({
  outcome: ReplayCli.outcomeOf(3),
  exitCode: 3,
  stdout: "",
  stderr: `environment: not run: ${changed}`
})

/** What the batch driver refused or failed with, as the lane's phase failure. */
const driverFailed = (lane: Lane) => (e: unknown): PhaseFailed => (e instanceof PhaseFailed ? e : failed(lane, message(e)))

/** The time `effect` started at, beside what it came to. */
const timed = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.flatMap(Clock.currentTimeMillis, (at) => Effect.map(effect, (value) => ({ value, startedAt: new Date(at) })))

/** One cell's replay as it ended: its exit code, its summary, when it started. */
export interface Ended {
  readonly code: number
  readonly summary: string
  readonly startedAt: Date
}

/** `result` with its cell's planes line on `found` (`planes.ts`), off the media report of its bundle at `bundle`, where a call was judged: a pass or a failure. */
const withPlanes = <C extends Cell>(result: CellResult<C>, found: Pick<LaneView.View, "chain">, bundle: string) =>
  result.status === "pass" || result.status === "failure"
    ? Effect.map(PlanesLine.bundledOf(bundle), (bundled) => withCollected(result, [PlanesLine.lineOf(result.cell.planes, found, bundled)]))
    : Effect.succeed(result)

/**
 * Each cell of `batch` judged once its lane's cells ended, under the
 * differences `found` states and the classification the pack states of the
 * lane (`judge.ts`), the pack's
 * additions to its bundle written first (`LaneHosting.bundled`), what the
 * rig's collectors answered of it joined (`cell.ts` `withCollected`) with what
 * its case's check in code finds (`case-check.ts`), then the
 * planes it exercised on `found`, and handed to `landed`; every one an error
 * where the batch's end did not run to its end (`batch.ts` `unjudgedOf`).
 * Each line of a check the lane does not make whose lines stand on a cell
 * (`notChecked`, `CollectorPlan.notCheckedIn`) reads `not-checked`.
 */
export const judgeAll = <C extends Cell>(
  pack: Pick<CampaignPack<C>, "typer" | "deltasOf">,
  hosting: Pick<LaneHosting<C, never, unknown>, "bundled">,
  lane: Lane,
  found: Pick<LaneView.View, "chain" | "differences">,
  placed: ReadonlyArray<Placed<C>>,
  batch: LaneBatch.Ended<ReadonlyArray<Ended>>,
  context: Pick<Context<C>, "landed">,
  notChecked: Verification.NotChecked = Verification.CHECKS_ALL
) => {
  const unjudged = unjudgedOf(batch)
  return Effect.forEach(placed, (p, i) => {
    const { code, summary, startedAt } = batch.value[i]!
    const judgedAs = judge(pack.typer, lane, p.cell, code, summary, p.bundle, found.differences, pack.deltasOf?.(lane), notChecked)
    const collected = batch.collected.flatMap((one) => one.cells.get(p.cell.id)?.verifications ?? [])
    const judged = judgedAs.pipe(
      Effect.map((result) => (unjudged !== undefined ? unjudgedAtEnd(result, unjudged) : result)),
      Effect.flatMap((result) => Effect.map(caseCheckOf(p, result), (found) => withCollected(result, [...collected, ...found]))),
      Effect.flatMap((result) => withPlanes(result, found, p.bundle)),
      Effect.map((result) => redInBox(result, batch.box))
    )
    return Effect.tap(Effect.andThen(hosting.bundled(p.cell, p.bundle), judged), (result) => context.landed(result, startedAt))
  })
}

/** `result` with `box`, what the box was like while its batch ran, where it ended red. */
const redInBox = <C extends Cell>(result: CellResult<C>, box: ReadonlyArray<Verification.Verification>): CellResult<C> =>
  result.status === "failure" || result.status === "error" ? withCollected(result, box) : result

/**
 * What a batch left dirty: how its batch process died, what its end gate read
 * the SUT holding, each rig collector whose close left the lab changed, and
 * `steps`, what its cells' operation steps left changed; the last two also as
 * what it left changed in the lab.
 */
const dirtyOf = (batch: LaneBatch.Ended<unknown>, steps?: string): { readonly dirty?: string; readonly leftChanged?: string } => {
  const said = (parts: ReadonlyArray<string | undefined>) => parts.filter((x): x is string => x !== undefined).join("; ")
  const changed = said([LaneBatch.leftChangedOf(batch), steps])
  const end = said([batch.deadHost, batch.dirty, changed === "" ? undefined : changed])
  return { ...(end === "" ? {} : { dirty: end }), ...(changed === "" ? {} : { leftChanged: changed }) }
}

/** How fast the run places its cells on `found`. */
const paceOf = (found: LaneView.View, { concurrency, stop }: Pick<Context, "concurrency" | "stop">): Pacing => {
  const pacing = pacingOf(found)
  return { ...pacing, concurrency: Math.min(pacing.concurrency, concurrency ?? pacing.concurrency), hurried: stop?.asked }
}

/** `ran`, ended and reported stopped where `stop` is asked first. */
const untilStopped = <R>(stop: Stop | undefined, ran: Effect.Effect<Ran, never, R>): Effect.Effect<Ran, never, R> => {
  if (stop === undefined) return ran
  const stopped = Effect.as(stop.wait, { code: STOPPED.exitCode, stdout: STOPPED.stdout, stderr: STOPPED.stderr })
  return Effect.suspend(() => (stop.asked() ? stopped : Effect.raceFirst(ran, stopped)))
}

const simulated = <C extends Cell, L extends LaneView.View, R>(
  pack: Pick<CampaignPack<C>, "typer" | "deltasOf" | "claimsOf">,
  hosting: LaneHosting<C, L, R>,
  lane: Lane,
  found: L,
  placed: ReadonlyArray<Placed<C>>,
  context: Context<C, L>
) =>
  Effect.gen(function*() {
    const box = yield* hosting.box(CELL_MEMORY_MAX)
    const batch = yield* inBatch(context, placed.map((p) => p.cell), {
      lane: found.id,
      stand: undefined,
      notChecked: CollectorPlan.notCheckedIn(context.catalog.rig, [found.loaded], "batch"),
      ...(yield* rigCollectorsOf(pack, lane, found, placed, context, (ended: ReadonlyArray<Ended>) => ended)),
      drive: () =>
        Effect.map(
          schedule(placed, paceOf(found, context), (p) =>
            Effect.map(
              timed(untilStopped(context.stop, exec(hosting.command, [p.spec], box).pipe(
                Effect.catch((e) => Effect.succeed({ code: 3, stdout: "", stderr: `environment: ${e.message}` }))
              ))),
              ({ value: ran, startedAt }): Ended => ({ code: ran.code, summary: `${ran.stdout}\n${ran.stderr}`, startedAt })
            )),
          (ended) => ({ value: ended, interrupted: 0 })
        )
    }).pipe(Effect.mapError(driverFailed(lane)))
    yield* context.ended ?? Effect.void
    const notChecked = CollectorPlan.notCheckedIn(context.catalog.rig, [found.loaded], "cell")
    const results = yield* judgeAll(pack, hosting, lane, found, placed, batch, context, notChecked)
    return { results, ...dirtyOf(batch) } satisfies LaneOutcome<C>
  })

/**
 * The lane's cells replayed by one batch, its lane held while it uses it; a cell asking for operation steps runs them
 * (`cell-steps.ts`), the labels of those its heals left changed pushed on
 * `left`.
 */
const replayed = <C extends Cell, L extends LaneView.View, R>(
  pack: Pick<CampaignPack<C>, "typer" | "deltasOf" | "claimsOf" | "verb">,
  hosting: LaneHosting<C, L, R>,
  lane: Lane,
  found: HostedOf<L>,
  placed: ReadonlyArray<Placed<C>>,
  context: Context<C, L>,
  left: Array<string>
) =>
  Effect.gen(function*() {
    const name = found.id
    const own = Effect.gen(function*() {
      const boxOf = yield* LaneUse.taken({ lane: name, patience: { waitMs: Locks.DEFAULT_WAIT_MS } }, `${pack.verb} ${context.root}`, context.watch).pipe(
        Effect.mapError((e) => failed(lane, e.message))
      )
      const refused = yield* hosting.refusal(found)
      if (refused === null) return boxOf
      const box = LaneUse.said(yield* boxOf)
      return yield* failed(lane, box === undefined ? refused : `${refused}; ${box}`)
    })
    const pacing = paceOf(found, context)
    const sutVariables = hosting.sutVariables(found)
    const events = yield* JobEvents.Service
    const sink = sinkOf(context.job === undefined ? undefined : { id: context.job, events }, "step")
    const operations = path.join(batchDirOf(context.root, lane, context.attempt), "operations")
    const ranOf = (p: Placed<C>, host: BatchHost, sut: SutHandle | undefined, settled: Effect.Effect<void>) => {
      const onSettled = () => void Effect.runFork(settled)
      if ((p.cell.operations ?? []).length === 0) return timed(host.run(p.spec, undefined, onSettled))
      const steps = stepsOf(found.loaded, plannedOf(p.cell, found.id, pack.claimsOf(p.cell)), operations, sink, sut)
      return timed(host.run(p.spec, steps.injector, onSettled)).pipe(
        Effect.ensuring(Effect.flatMap(steps.healed, (labels) => Effect.sync(() => void left.push(...labels))))
      )
    }
    const unrun = new Set<string>()
    const cellOf = (
      p: Placed<C>,
      host: BatchHost,
      sut: SutHandle | undefined,
      cells: CellCollectors.CellCollectors,
      settled: Effect.Effect<void>
    ) =>
      Effect.suspend(() => {
        const changed = stepsLeftChangedOf(left)
        if (changed !== undefined || context.stop?.asked() === true) {
          unrun.add(p.cell.id)
          const report = changed === undefined ? STOPPED : notRunOf(changed)
          return Effect.map(timed(Effect.succeed(report)), (value) => ({ value, held: Effect.void }))
        }
        return cells.around(p.cell.id, ranOf(p, host, sut, settled), ({ value: report }) =>
          describedAlone(pack, lane, found, p, context.attempt, { code: report.exitCode, summary: `${report.stdout}\n${report.stderr}` }))
      })
    const { borrowed } = context
    const batch = yield* inBatch(context, placed.map((p) => p.cell), {
      lane: name,
      hold: borrowed === undefined ? own : Effect.succeed(borrowed.box),
      ...(borrowed === undefined ? {} : { host: borrowed.host, sut: borrowed.sut }),
      notChecked: CollectorPlan.notCheckedIn(context.catalog.rig, [found.loaded], "batch"),
      stand: {
        under: batchDirOf(context.root, lane, context.attempt),
        memoryMax: CELL_MEMORY_MAX,
        cells: Math.min(placed.length, pacing.concurrency),
        provisioned: hosting.provisioned(found, context.routing),
        ...(sutVariables === undefined ? {} : { sutVariables })
      },
      ...(yield* rigCollectorsOf(
        pack,
        lane,
        found,
        placed,
        context,
        (reports: ReadonlyArray<{ readonly value: HostReport }>): ReadonlyArray<Exited> =>
          reports.map(({ value: report }) => ({ code: report.exitCode, summary: `${report.stdout}\n${report.stderr}` })),
        unrun
      )),
      drive: ({ host, sut, cells }) =>
        host === undefined
          ? Effect.fail(failed(lane, `${name} has no batch process`))
          : Effect.map(
            schedule(placed, pacing, (p, settled) => cellOf(p, host, sut, cells, settled), (ran) => ran.held),
            (ran) => ({ value: ran.map((one) => one.value), interrupted: 0 })
          )
    }).pipe(Effect.mapError(driverFailed(lane)))
    return {
      ...batch,
      value: batch.value.map(({ value: report, startedAt }): Ended => ({
        code: report.exitCode,
        summary: `${report.stdout}\n${report.stderr}`,
        startedAt
      }))
    }
  })

/** The lane's batch replayed, what the box was like said, then its cells judged: the lane is given back by then. */
const hosted = <C extends Cell, L extends LaneView.View, R>(
  pack: Pick<CampaignPack<C>, "typer" | "deltasOf" | "claimsOf" | "verb">,
  hosting: LaneHosting<C, L, R>,
  lane: Lane,
  found: HostedOf<L>,
  placed: ReadonlyArray<Placed<C>>,
  context: Context<C, L>
) =>
  Effect.suspend(() => {
    const left: Array<string> = []
    const ran = Effect.tap(replayed(pack, hosting, lane, found, placed, context, left), (batch) => {
      const box = LaneUse.said(batch.box)
      const said = [...(box === undefined ? [] : [box]), ...batch.connections]
      return Effect.andThen(context.ended ?? Effect.void, Effect.forEach(said, (line) => Console.log(`[replay] ${found.id}: ${line}`)))
    })
    return Effect.flatMap(ran, (batch) =>
      Effect.map(
        judgeAll(pack, hosting, lane, found, placed, batch, context, CollectorPlan.notCheckedIn(context.catalog.rig, [found.loaded], "cell")),
        (results) => ({
          results,
          ...dirtyOf(batch, stepsLeftChangedOf(left)),
          ...(batch.connections.length === 0 ? {} : { connections: batch.connections })
        } satisfies LaneOutcome<C>)
      ))
  })

/** Replay `cells` on `lane` under the pack's lane hosting. */
export const replayLane = <C extends Cell, L extends LaneView.View, R>(
  pack: Pick<CampaignPack<C>, "typer" | "deltasOf" | "claimsOf" | "verb">,
  hosting: LaneHosting<C, L, R>,
  lane: Lane,
  cells: ReadonlyArray<C>,
  context: Context<C, L>
) =>
  Effect.gen(function*() {
    const found = catalogLane(hosting.prefix, context.catalog, lane)
    if (found === undefined) return yield* Effect.fail(failed(lane, "the lane catalog holds no such lane"))
    if (context.quick && found.kind !== "simulated") return yield* Effect.fail(failed(lane, "--quick runs the simulated lane only"))
    const unfit = refusalOf(hosting.needs, found) ?? unbuiltOf(found)
    if (unfit !== undefined) return yield* Effect.fail(failed(lane, unfit))
    const placed = yield* place(hosting, lane, found, cells, context).pipe(Effect.mapError((e) => failed(lane, message(e))))
    if (found.kind === "simulated") return yield* simulated(pack, hosting, lane, found, placed, context)
    return yield* hosted(pack, hosting, lane, found as HostedOf<L>, placed, context)
  })
