/**
 * The lanes of a session, each apart: its runs one after the other, what it
 * keeps standing between them (`run-stand.ts`), its last result. A run holds
 * the lane's locks from before its first call to the end of its last; between
 * two runs the lane stands without them, and goes down when another run asks
 * for it, after the idle time, or when the session closes.
 */
import { bundleNameOf } from "@sip/campaign-runner/attempts"
import type { Cell, CellResult } from "@sip/campaign-runner/cell"
import * as KeptAudio from "@sip/campaign-runner/kept-audio"
import { catalogLane, pacingOf } from "@sip/campaign-runner/lanes"
import type { CampaignPack } from "@sip/campaign-runner/pack"
import { type LaneHosting as Hosting, replayLane } from "@sip/campaign-runner/replay"
import type { LaneOutcome } from "@sip/campaign-runner/run"
import { Collectors, LaneHosting, LaneUse, Locks, type Roots, Session, StandingLanes } from "@sip/corpus"
import { laneOf } from "@sip/lab-host/lane-hosting"
import { LaneCatalog, type LaneView } from "@sip/rig"
import type { SessionHost } from "@sip/session"
import type { Declared } from "@sip/workspace/campaign-tags"
import { Attachments, Batches, JobEvents, Sessions } from "@sip/store"
import * as Deferred from "effect/Deferred"
import * as Duration from "effect/Duration"
import * as Effect from "effect/Effect"
import * as Exit from "effect/Exit"
import * as Fiber from "effect/Fiber"
import type * as FileSystem from "effect/FileSystem"
import * as Latch from "effect/Latch"
import * as Layer from "effect/Layer"
import * as Scope from "effect/Scope"
import * as Semaphore from "effect/Semaphore"
import type * as ChildProcessSpawner from "effect/unstable/process/ChildProcessSpawner"
import * as path from "node:path"
import { RunAudio } from "./run-audio.ts"
import { LaneHeld, LaneUnready } from "./run-errors.ts"
import { RunNumbers } from "./run-numbers.ts"
import { followed } from "./run-progress.ts"
import { type CaseRun, caseRunOf, LaneRun, notStarted, recordsUnclaimed } from "./run-results.ts"
import { takenOn, unansweredOn } from "./run-selection.ts"
import { type Stand, stood } from "./run-stand.ts"
import { RunTurns } from "./run-turns.ts"

/** What a run on a lane needs of the pack beside its cases. */
export interface LanePack<C extends Cell, L extends LaneView.View, R> {
  /** What the campaign runner reads of the pack for the cells of a lane, or why the lane is refused. */
  readonly campaignOf: (lane: L) => Effect.Effect<Pick<CampaignPack<C>, "typer" | "deltasOf" | "claimsOf" | "verb" | "own" | "timerKeys">, string, R>
  /** Why a case of a session does not run on `lane`; undefined where it does. */
  readonly unrunnable: (lane: L, cell: C) => string | undefined
  readonly hostingOf: (audio: KeptAudio.Level | undefined) => Hosting<C, L, R>
  readonly deploymentOf: (catalog: LaneCatalog.Catalog<L>) => Effect.Effect<LaneHosting.Interface, never, R>
  /** The backend that routes the calls (`host:port`); empty where the lanes need none. */
  readonly routing: string
  /** The calls a system whose metrics are at `metrics` holds; undefined where it does not tell. */
  readonly openCalls: (metrics: string) => Effect.Effect<number | undefined>
}

/** What the runs of a session need of the box. */
export type Services = FileSystem.FileSystem | ChildProcessSpawner.ChildProcessSpawner | Roots.Service

/** The cells of one run, and how it runs them. */
export interface Placed<C extends Cell, L extends LaneView.View> {
  readonly catalog: LaneCatalog.Catalog<L>
  readonly cells: ReadonlyArray<C>
  /** The ids of the cells that claim nothing of their call records. */
  readonly unclaimed: ReadonlySet<string>
  /** The campaign tags the workspace declares. */
  readonly declared: Declared
  /** The run's directory. */
  readonly directory: string
  readonly within: number
  readonly concurrency: number | undefined
  readonly audio: KeptAudio.Level | undefined
  /** What each cell dials, by its id. */
  readonly dials: ReadonlyMap<string, RunTurns.Dial>
}

/** A stand with the lane it stands as, which its file may no longer state. */
interface Standing<L extends LaneView.View> extends Stand {
  readonly catalog: LaneCatalog.Catalog<L>
  readonly stated: string
}

/** A run asked and not over: its stop, which resolves once it is told. */
interface Running {
  readonly stop: Effect.Effect<void>
}

/** What `lane`'s files state, to tell a change. */
const statedOf = ({ loaded }: LaneView.View): string => JSON.stringify([loaded.lane, [...loaded.parts.values()]])

/** A run of a session is no job: it records nothing in a store. */
const NO_STORE = Layer.mergeAll(Layer.mock(JobEvents.Service, {}), Layer.mock(Batches.Service, {}), Layer.mock(Attachments.Service, {}))

const NEXT_HELD = "Wait for its end or stop it, then run again. `lanes()` tells which lanes are free."
/** Why a lane goes down for another one of its session. */
const SHARED = "another lane of this session has one of its addresses"
const NEXT_UNREADY = "Correct what it says, then run again."

/** The lanes of the session `host`, its runs and stands in a scope of their own that `scope` closes. */
export const make = Effect.fn("RunLanes.make")(function*<C extends Cell, L extends LaneView.View, R>(
  pack: LanePack<C, L, R | Services>,
  host: Pick<SessionHost, "id" | "directory" | "holds" | "progress" | "leaves" | "aside">,
  idle: Duration.Duration
) {
  const work = yield* Scope.make()
  const root = path.dirname(path.dirname(host.directory))
  const by = `a run of session ${host.id}`
  const keepers = new Map<string, Keeper>()
  let stands = 0

  interface Keeper {
    readonly id: string
    /** One permit: a run, or what brings the lane down. */
    readonly turn: Semaphore.Semaphore
    readonly runs: Set<Running>
    stand?: Standing<L> | undefined
    /** The stand a run has told the suspicions of. */
    told?: Standing<L> | undefined
    /** Those its batch process keeps for calls that failed. */
    readonly numbers: RunNumbers
    /** Why the lane went down since its last run. */
    wentDown?: string | undefined
    idling?: Fiber.Fiber<unknown> | undefined
    last?: LaneRun | undefined
  }

  const keeperOf = (id: string): Keeper => {
    const known = keepers.get(id)
    if (known !== undefined) return known
    const made: Keeper = { id, turn: Semaphore.makeUnsafe(1), runs: new Set(), numbers: new RunNumbers() }
    keepers.set(id, made)
    return made
  }

  const tellHeld = Effect.suspend(() =>
    host.holds([...keepers.values()].filter(({ runs, stand }) => stand !== undefined || runs.size > 0).map(({ id }) => id))
  )

  const down = (keeper: Keeper, why: string | undefined) =>
    Effect.suspend(() => {
      const { stand } = keeper
      keeper.stand = undefined
      keeper.wentDown = why
      keeper.numbers.clear()
      return stand === undefined ? Effect.void : Effect.andThen(stand.close, tellHeld)
    }).pipe(Effect.uninterruptible)

  /** Brings the lane down once it has had no run for the idle time. */
  const idles = (keeper: Keeper) =>
    Effect.sleep(idle).pipe(
      Effect.andThen(keeper.turn.withPermits(1)(down(keeper, `no run used it for ${Duration.format(idle)}`))),
      host.aside,
      Effect.forkIn(work),
      Effect.map((fiber) => void (keeper.idling = fiber))
    )

  const unready = (lane: string, next = NEXT_UNREADY) => (error: { readonly message: string }) =>
    new LaneUnready({ lane, detail: error.message, next })

  /** The lane `found` of `keeper` stood as `hosting` says. */
  const standing = Effect.fn("RunLanes.standing")(function*(
    keeper: Keeper,
    found: Extract<L, { readonly kind: "hosted" }>,
    catalog: LaneCatalog.Catalog<L>,
    hosting: Hosting<C, L, R | Services>
  ) {
    const { id } = keeper
    const refused = yield* hosting.refusal(found)
    if (refused !== null) return yield* unready(id)({ message: refused })
    const lane = laneOf(found)
    stands += 1
    const stand = yield* stood(id, {
      under: path.join(host.directory, "lanes", `${id}-${stands}`),
      cells: pacingOf(found).concurrency,
      provisioned: hosting.provisioned(found, pack.routing),
      variables: hosting.sutVariables(found)
    }, { session: host.id, root, lane: id, locks: Session.isLocked(lane) ? Session.laneLocks(id, lane).map(({ name }) => name) : [] }).pipe(
      Effect.mapError(unready(id))
    )
    keeper.wentDown = undefined
    keeper.stand = { ...stand, catalog, stated: statedOf(found) }
    yield* tellHeld
    return keeper.stand
  })

  /** The calls the system holds before a run, which its end does not charge to it; `waits` hears of the wait for their end. */
  const openBefore = Effect.fn("RunLanes.openBefore")(function*({ host: batch, sut }: Stand, waits: (whom: string) => Effect.Effect<void>) {
    const open = sut?.metrics === undefined ? undefined : yield* pack.openCalls(sut.metrics)
    if (open === undefined || open === 0) return { open }
    yield* waits(`the end of ${open} call(s) that the system holds`)
    const [took] = yield* Effect.timed(Effect.ignore(batch.gates()))
    const seconds = Math.round(Duration.toSeconds(took))
    return { open, note: `the system held ${open} call(s) before the first case: the run waited ${seconds} s for them to end, and up to as long again after its last case` }
  })

  interface Stop {
    readonly asked: () => boolean
    readonly wait: Effect.Effect<void>
  }

  const layersOf = (catalog: LaneCatalog.Catalog<L>, directory: string) =>
    Layer.mergeAll(
      Collectors.layerOf(catalog.rig, catalog.lanes.map(({ loaded }) => loaded)),
      Layer.effect(LaneHosting.Service, Effect.map(pack.deploymentOf(catalog), (one) => LaneHosting.Service.of(one))),
      Sessions.layer(directory),
      NO_STORE
    )

  const laneIn = (catalog: LaneCatalog.Catalog<L>, id: string): L => catalogLane(pack.hostingOf(undefined).prefix, catalog, id)!

  /** What became of the lane of `keeper` since its last run, its files stating `now`. */
  const notesOf = ({ id, stand, wentDown }: Keeper, now: L): Array<string> => {
    if (stand === undefined) return wentDown === undefined ? [] : [`the lane stood again: ${wentDown}`]
    return stand.stated === statedOf(now)
      ? []
      : [`the file of the lane changed since it stands: \`stop\` with the target \`lane:${id}\`, then run again to use it`]
  }

  /** The result of a run that a stop kept from its first call. */
  const neverRan = (id: string, { cells, directory, within }: Placed<C, L>, notes: ReadonlyArray<string> = []) =>
    new LaneRun(id, within, cells.map((cell): CaseRun => notStarted(id, cell, bundleOf(directory, cell))), undefined, notes)

  /** One run on the lane of `keeper`, whose turn it is. */
  const ran = Effect.fn("RunLanes.ran")(function*(keeper: Keeper, placed: Placed<C, L>, stop: Stop, progress: (line: string) => Effect.Effect<void>) {
    const { id } = keeper
    const { directory, within } = placed
    const hosting = pack.hostingOf(placed.audio)
    const why = keeper.stand?.renewal()
    if (why !== undefined) yield* down(keeper, why)
    const notes = notesOf(keeper, laneIn(placed.catalog, id))
    const catalog = keeper.stand?.catalog ?? placed.catalog
    const found = laneIn(catalog, id)
    const silent = RunAudio.silentOf(placed.audio, found, placed.cells)
    if (silent !== undefined) notes.push(silent)
    const locked = yield* Scope.make()
    const byNumber = found.kind === "hosted" && RunTurns.isByNumber(found.loaded.lane.correlation?.strategy)
    const follow = followed(id, {
      concurrency: Math.min(pacingOf(found).concurrency, placed.concurrency ?? Infinity),
      dials: byNumber ? placed.dials : new Map(),
      numbers: keeper.numbers
    }, progress)

    const waits = (whom: string | undefined) => whom === undefined ? Effect.void : progress(`waits for ${whom}`)

    const take = (waitMs: number) =>
      LaneUse.taken({ lane: id, patience: { waitMs } }, by, waits, { session: host.id, lane: id }).pipe(Scope.provide(locked))

    /** Takes the lane's locks. A run of this session on a lane that shares an address is waited for, this one down meanwhile, for that run needs its addresses. */
    const takes = take(0).pipe(
      Effect.catchTag("Session.Held", (error) => {
        if (!error.held.includes(by)) return Effect.fail(error)
        if (keeper.stand !== undefined) notes.push(`the lane stood again: ${SHARED}`)
        return Effect.andThen(down(keeper, SHARED), take(Locks.DEFAULT_WAIT_MS))
      }),
      Effect.catchTags({
        "Session.Held": ({ held }) => Effect.fail(new LaneHeld({ lane: id, by: held, next: NEXT_HELD })),
        "Corpus.RootsUnstated": (error) => Effect.fail(unready(id)(error)),
        "Corpus.LaneUnstated": (error) => Effect.fail(unready(id)(error))
      })
    )

    const hosted = (cells: ReadonlyArray<C>, box: Effect.Success<typeof takes>) => Effect.gen(function*() {
      const stand = keeper.stand ?? (yield* standing(keeper, found as Extract<L, { readonly kind: "hosted" }>, catalog, hosting))
      if (keeper.told !== stand) notes.push(...(stand.sut?.suspicions ?? []).map((one) => `warning: ${one}`))
      keeper.told = stand
      const { note, open } = yield* openBefore(stand, waits)
      if (note !== undefined) notes.push(note)
      return { stand, open, box, lent: stand.lend(cells.length, follow.hears) }
    })

    return yield* Effect.gen(function*() {
      const campaign = yield* Effect.mapError(pack.campaignOf(found), (message) => unready(id)({ message }))
      const { cells, skipped } = yield* takenOn({ timerKeys: campaign.timerKeys, unrunnable: pack.unrunnable }, catalog, found, placed.cells, placed.declared)
      const read = { within, unanswered: unansweredOn(catalog.rig, found) }
      const claimed = (result: CellResult<C>) => (placed.unclaimed.has(result.cell.id) ? recordsUnclaimed(result) : result)
      const resultOf = (result: CellResult<C>) => caseRunOf(campaign.own, id, claimed(result), bundleOf(directory, result.cell), read)
      if (cells.length === 0) return new LaneRun(id, within, yield* Effect.forEach(skipped.values(), resultOf), undefined, notes)
      const taken = Effect.andThen(Effect.mapError(hosting.ready([found], waits), unready(id)), found.kind === "simulated" ? Effect.succeed(undefined) : takes)
      const box = yield* Effect.raceFirst(taken, Effect.as(stop.wait, undefined))
      if (stop.asked()) return neverRan(id, placed, notes)
      const ready = box === undefined ? undefined : yield* hosted(cells, box)
      yield* follow.begins(cells.map((cell) => cell.id))
      const hangUp = ready === undefined
        ? undefined
        : yield* Effect.forkChild(Effect.andThen(stop.wait, ready.stand.host.hangup()))
      const outcome: LaneOutcome<C> = yield* replayLane(campaign, hosting, id, cells, {
        catalog,
        root: directory,
        bundles: path.join(directory, "bundles"),
        routing: pack.routing,
        landed: () => Effect.void,
        quick: false,
        attempt: 1,
        job: undefined,
        ended: Scope.close(locked, Exit.void),
        concurrency: placed.concurrency,
        stop,
        ...(ready === undefined ? {} : { borrowed: { ...ready.lent, box: ready.box } })
      }).pipe(Effect.mapError(unready(id)))
      if (hangUp !== undefined) yield* Fiber.interrupt(hangUp)
      if (outcome.dirty !== undefined) notes.push(outcome.dirty)
      notes.push(...(outcome.connections ?? []))
      notes.push(...follow.notes())
      yield* KeptAudio.prune(placed.audio, campaign.own, outcome.results.map(claimed))
      const landed = new Map([...skipped, ...outcome.results.map((result) => [result.cell.id, result] as const)])
      const results = yield* Effect.forEach(placed.cells, (cell) => resultOf(landed.get(cell.id)!), { concurrency: 8 })
      return new LaneRun(id, within, results, ready?.open, notes)
    }).pipe(
      Effect.ensuring(Scope.close(locked, Exit.void)),
      Effect.provide(layersOf(catalog, directory))
    )
  })

  const bundleOf = (directory: string, cell: Pick<Cell, "id">): string => path.join(directory, "bundles", bundleNameOf(cell, 1))

  /** Runs `placed` on the lane `id` once it is its turn there. An interruption ends its calls first; the result stays the lane's last, and the session's call leaves it. */
  const run = Effect.fn("RunLanes.run")(function*(id: string, placed: Placed<C, L>) {
    const keeper = keeperOf(id)
    const context = yield* Effect.context()
    const progress = (line: string) => Effect.provideContext(host.progress(line), context)
    const result = yield* Deferred.make<LaneRun, LaneHeld | LaneUnready>()
    const told = Latch.makeUnsafe()
    let asked = false
    let started = false
    const turn = Effect.gen(function*() {
      if (asked) return
      started = true
      const { idling } = keeper
      keeper.idling = undefined
      if (idling !== undefined) yield* Fiber.interrupt(idling)
      yield* tellHeld
      const exit = yield* Effect.exit(ran(keeper, placed, { asked: () => asked, wait: told.await }, progress))
      if (Exit.isSuccess(exit)) keeper.last = exit.value
      yield* Deferred.done(result, exit)
    })
    const running: Running = {
      stop: Effect.suspend(() => {
        asked = true
        return Effect.andThen(told.open, started ? Effect.void : Effect.asVoid(Deferred.succeed(result, neverRan(id, placed))))
      })
    }
    const over = Effect.suspend(() => {
      keeper.runs.delete(running)
      return Effect.andThen(tellHeld, keeper.stand === undefined || keeper.runs.size > 0 ? Effect.void : idles(keeper))
    })
    return yield* Effect.uninterruptibleMask((restore) =>
      Effect.gen(function*() {
        if (keeper.runs.size > 0) yield* progress(`waits for an earlier run of this session on ${id}`)
        keeper.runs.add(running)
        yield* keeper.turn.withPermits(1)(turn).pipe(Effect.interruptible, Effect.ensuring(over), host.aside, Effect.forkIn(work))
        return yield* restore(Deferred.await(result)).pipe(
          Effect.onInterrupt(() => Effect.andThen(running.stop, Effect.ignore(Effect.flatMap(Deferred.await(result), host.leaves))))
        )
      })
    )
  })

  /** Resolves once nothing stands of the lane of `keeper`. */
  const isDown = (keeper: Keeper) =>
    Effect.gen(function*() {
      while (keeper.stand !== undefined) yield* Effect.sleep("50 millis")
    })

  /** Brings the lane `id` down: for `other`, once the run in progress is over; for the session's own user, whose runs on it are stopped. */
  const stopLane = Effect.fn("RunLanes.stopLane")(function*(id: string, other: string | undefined) {
    const keeper = keepers.get(id)
    if (keeper === undefined || (keeper.stand === undefined && keeper.runs.size === 0)) return undefined
    const stopped = other === undefined ? [...keeper.runs] : []
    yield* Effect.forEach(stopped, ({ stop }) => stop)
    const stands = keeper.stand !== undefined
    const downs = keeper.turn.withPermits(1)(down(keeper, other === undefined ? undefined : `it was given to ${other}`))
    yield* other === undefined ? downs : Effect.raceFirst(downs, isDown(keeper))
    const runs = stopped.length === 0 ? "" : `; ${stopped.length} run(s) on it stopped, the last result is \`last\` in \`lanes()\``
    return `the lane ${id} ${stands ? "is down" : "is free"}${runs}`
  })

  yield* Effect.addFinalizer(() =>
    Effect.gen(function*() {
      yield* Effect.forEach(keepers.keys(), (id) => stopLane(id, undefined), { concurrency: "unbounded" })
      yield* Scope.close(work, Exit.void)
    })
  )

  return { run, stopLane, stateOf: (id: string) => keepers.get(id) }
})

/** Who else has a lane that `lane` states: the run that holds it, or the session that keeps it standing. What a dead session left of a lane is ended first. */
export const othersOn = Effect.fn("RunLanes.othersOn")(function*(view: LaneView.View, session: string) {
  const lane = laneOf(view)
  if (!Session.isLocked(lane)) return undefined
  const names = Session.laneLocks(view.id, lane).map(({ name }) => name)
  for (const name of names) {
    const held = yield* Locks.heldBy(name)
    if (held !== undefined) return { state: "held" as const, detail: held }
  }
  const kept = (yield* StandingLanes.on(names)).find((one) => one.session !== session)
  return kept === undefined
    ? undefined
    : { state: "free" as const, detail: `session ${kept.session} keeps it up since ${kept.since}, and gives it to the next run` }
})

export * as RunLanes from "./run-lanes.ts"
