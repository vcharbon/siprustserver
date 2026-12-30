/**
 * WHICH lock each phase of the pipeline takes.
 *
 * `locks.ts` says how mutual exclusion works; this says who needs it. A CUT
 * needs nothing: its prep number comes from a sequence and everything under
 * it is named by content, so two cuts cannot write over each other. A REPLAY
 * takes two locks that have nothing to do with each other:
 *
 * - the lane's ({@link forLane}), needed: the addresses its lane binds or
 *   drives, its system's operator ones among them, held from just before the system stands until it is down, whatever
 *   the size of the replay. Two lanes sharing an address wait for each other,
 *   two that share none run together. A lane on a simulated clock binds
 *   nothing, and one its file states not exclusive takes any number at once:
 *   neither is locked. A session keeps its lane standing between two runs with
 *   no lock on it, and gives it back to whoever takes it (`standing-lanes.ts`);
 * - the load limit ({@link forLoad}), for the box's memory: a LARGE replay
 *   alone takes it, once, around all its batches. A small one never takes it,
 *   never waits for it and never holds a large one back.
 *
 * The order is LOAD LIMIT, then an environment's lock (`@sip/campaign-runner`
 * `exclusive.ts`), then LANE: a large replay queueing for memory holds nothing
 * a small one needs.
 *
 * Each is an Effect RESOURCE: taken into the caller's scope and given back
 * when that scope closes, on success, failure and interruption alike. The one
 * way a lock outlives its holder is the process dying without closing its
 * scope, and for that the stale-holder rule of `locks.ts` stands.
 */
import * as Effect from "effect/Effect"
import type * as FileSystem from "effect/FileSystem"
import * as Schema from "effect/Schema"
import type * as Scope from "effect/Scope"
import { LaneHosting, type Roots } from "./deployment/index.js"
import * as Locks from "./locks.js"
import type { Options } from "./options.js"
import * as StandingLanes from "./standing-lanes.js"

/** The most cells a small replay runs; one of more is large, and takes the load limit. */
export const SMALL_RUN_CELLS = 100

/** The lane or the load limit, refused: `held` names who has it and since when. */
export class Held extends Schema.TaggedError<Held>()("Session.Held", { held: Schema.String }) {
  override get message(): string {
    return `${this.held}: stop it, or run again once it ended`
  }
}

/**
 * One lock into the scope: waited for on the fiber, or `Held`; released with
 * the scope. The WAIT is interruptible — a stop that lands while a lock is
 * queued for ends the wait at once — and a lock once taken is handed to the
 * scope before anything can interrupt again.
 */
const acquire = <E, R>(
  take: Effect.Effect<Locks.Taken | Locks.Held, E, R>
): Effect.Effect<Locks.Taken, Held | E, R | Scope.Scope> =>
  Effect.uninterruptibleMask((restore) =>
    Effect.gen(function*() {
      const taken = yield* restore(take)
      if (!Locks.isTaken(taken)) return yield* Effect.fail(new Held({ held: taken.held }))
      yield* Effect.addFinalizer(() => taken.release)
      return taken
    })
  )

/** One lock of a lane: its name under the lock root, and what a wait calls it. */
export interface LaneLock {
  readonly name: string
  readonly thing: string
}

/**
 * The locks the lane `id` takes while it is used: one per address its file
 * states, in one order whatever the lane, so two lanes sharing several never
 * wait on each other; one of its own name where its file states none.
 */
export const laneLocks = (id: string, lane: Pick<LaneHosting.Lane, "addresses">): ReadonlyArray<LaneLock> => {
  const addresses = [...new Set(lane.addresses ?? [])].sort()
  return addresses.length === 0
    ? [{ name: `lane-${id}`, thing: `lane ${id}` }]
    : addresses.map((address) => ({ name: `address-${address.replace(/[^\w.-]+/g, "_")}`, thing: `lane ${id} (${address})` }))
}

type Requirements = Scope.Scope | FileSystem.FileSystem | Roots.Service | LaneHosting.Service

/** Whether a run takes the lane for itself: it runs on a real clock, and its file does not state otherwise. */
export const isLocked = (lane: Pick<LaneHosting.Lane, "clock" | "exclusive">): boolean => lane.clock === "real" && lane.exclusive

/**
 * The lane `options` name held for the caller's scope, where it is one run's
 * at a time ({@link isLocked}). A lane that a session keeps standing there is
 * given back first, but for the caller's own, `mine`. `watch` hears whom it
 * waits for.
 */
export const forLane = (
  options: Pick<Options, "lane" | "patience">,
  what: string,
  watch?: Locks.Watch,
  mine?: StandingLanes.Owner
): Effect.Effect<void, Held | Roots.RootsUnstated | LaneHosting.LaneUnstated, Requirements> =>
  Effect.gen(function*() {
    const lane = yield* (yield* LaneHosting.Service).lane(options.lane)
    if (!isLocked(lane)) return
    const locks = laneLocks(options.lane, lane)
    for (const { name, thing } of locks) {
      yield* acquire(Locks.exclusive(name, what, options.patience, watch, thing))
    }
    yield* StandingLanes.givenBack(locks.map(({ name }) => name), what, mine, watch).pipe(
      Effect.catchTag("StandingLanes.Kept", ({ detail }) => Effect.fail(new Held({ held: detail })))
    )
  })

/**
 * The load limit held for the caller's scope, where a replay of `cells` cells
 * on `lanes` is large: alone where a lane of it runs on a real clock, with the
 * other large ones where none does. A small replay takes nothing.
 */
export const forLoad = (
  options: { readonly lanes: ReadonlyArray<string>; readonly patience: Locks.Patience },
  cells: number,
  what: string,
  watch?: Locks.Watch
): Effect.Effect<void, Held | Roots.RootsUnstated | LaneHosting.LaneUnstated, Requirements> =>
  Effect.gen(function*() {
    if (cells <= SMALL_RUN_CELLS) return
    const hosting = yield* LaneHosting.Service
    const lanes = yield* Effect.forEach(options.lanes, (lane) => hosting.lane(lane))
    const take = lanes.some((lane) => lane.clock === "real") ? Locks.largeAlone : Locks.largeTogether
    yield* acquire(take(what, options.patience, watch))
  })
