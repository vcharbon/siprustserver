/**
 * What a scope's collectors run with in this orchestration (`@sip/rig`
 * `CollectorRun`): their named box-wide locks, each the exclusive lock
 * `collector-<name>` under the lock root (`locks.ts`), taken all or none in
 * the order of their names; and where their events go, the run's output and,
 * on a job, the job's events, where a `lab-left-changed` event is the job's
 * mark (`@sip/store` `JobEvents`).
 */
import type { CollectorRun } from "@sip/rig"
import { type JobEvents, Sessions } from "@sip/store"
import * as Console from "effect/Console"
import * as Effect from "effect/Effect"
import type * as FileSystem from "effect/FileSystem"
import type { Roots } from "../deployment/index.js"
import * as Job from "../jobs/job.js"
import * as Locks from "../locks.js"
import * as path from "node:path"

/** The prefix of a collector lock's name under the lock root, apart from the lanes' own. */
export const LOCK_PREFIX = "collector-"

/**
 * The directory a job's collectors keep theirs under (`collectors/`) and what
 * they attach to the job in: job `job`'s own in the session tree
 * (`Job.jobDir`), the tree the store keeps every attached file under; `dir`
 * for work no job row files, whose attachments no row holds.
 */
export const jobHolderOf = (job: number | undefined, dir: string): Effect.Effect<string, never, Sessions.Service> =>
  job === undefined ? Effect.succeed(dir) : Effect.map(Sessions.Service, (root) => Job.jobDir(root.dir, job))

/**
 * The directory the collectors of job `job`'s batch `batch` keep theirs under
 * (`collectors/`) and what they attach to the batch in: `batches/<batch>`
 * under the job's own in the session tree `sessions` (`Job.jobDir`), which the
 * store keeps every attached file under and a forget of the job removes.
 * `batch`, a relative path, names the batch apart from the job's others.
 */
export const batchHolderOf = (sessions: string, job: number, batch: string): string =>
  path.join(Job.jobDir(sessions, job), "batches", batch)

/**
 * The locker over the box-wide exclusive locks, a holder waiting up to
 * `waitMs` for each, saying whom it waits for to `watch`. Where work is
 * stopped by an event rather than an interruption, `stop` completes on it and
 * ends the wait, the locks not taken. A lock taken is recorded before an
 * interruption or a stop can land, so a take cut short gives back every lock
 * it got.
 */
export const locker = (
  waitMs: number = Locks.DEFAULT_WAIT_MS,
  watch?: Locks.Watch,
  stop?: Effect.Effect<unknown>
): Effect.Effect<CollectorRun.Locker, never, FileSystem.FileSystem | Roots.Service> =>
  Effect.map(Effect.context<FileSystem.FileSystem | Roots.Service>(), (context) => (names, holder) => {
    const taken: Array<Locks.Taken> = []
    const release = Effect.suspend(() => Effect.forEach(taken.splice(0).reverse(), (lock) => lock.release, { discard: true }))
    const takeOne = (name: string) =>
      Effect.uninterruptibleMask((restore) =>
        Effect.tap(
          restore(Locks.exclusive(`${LOCK_PREFIX}${name}`, `collector ${holder}`, { waitMs }, watch, `the collector lock ${name}`)),
          (got) => Effect.sync(() => void (Locks.isTaken(got) && taken.push(got)))
        )
      ).pipe(Effect.mapError((error) => error.message))
    const stopped = (name: string) =>
      stop === undefined ? Effect.never : Effect.andThen(stop, Effect.fail(`stopped while it waited for the collector lock ${name}`))
    return Effect.gen(function*() {
      for (const name of [...new Set(names)].sort()) {
        const got = yield* Effect.raceFirst(takeOne(name), stopped(name))
        if (!Locks.isTaken(got)) return yield* Effect.fail(got.held)
      }
      const held = [...taken]
      return Effect.forEach(held.reverse(), (lock) => lock.release, { discard: true })
    }).pipe(
      Effect.onError(() => release),
      Effect.provideContext(context)
    )
  })

/** `ms` in words: milliseconds under a second, else seconds to the tenth. */
export const durationOf = (ms: number): string => (Math.round(ms) < 1_000 ? `${Math.round(ms)} ms` : `${(ms / 1_000).toFixed(1)} s`)

/** `event` as a line of the run's output, with the time its step took where `tookMs` states it. */
export const lineOf = (event: CollectorRun.Event, tookMs?: number): string =>
  `[collector] ${event.collector}: ${event.phase}${tookMs === undefined ? "" : ` (${durationOf(tookMs)})`}` +
  (event.message === undefined ? "" : `: ${event.message}`)

/** The phase that starts each step, and those that end it. */
const STARTS: ReadonlySet<CollectorRun.Phase> = new Set(["open", "collect", "close"])
const ENDS: ReadonlySet<CollectorRun.Phase> = new Set(["opened", "collected", "closed", "failed"])

/**
 * The time each collector's step took, on the events' clock: the start phase
 * of a step remembered by collector, its end phase answered with the time
 * since and forgotten; undefined for any other event.
 */
const stepTimer = () => {
  const started = new Map<string, number>()
  return (event: CollectorRun.Event): number | undefined => {
    if (STARTS.has(event.phase)) {
      started.set(event.collector, event.clock_ms)
      return undefined
    }
    const at = started.get(event.collector)
    if (!ENDS.has(event.phase) || at === undefined) return undefined
    started.delete(event.collector)
    return event.clock_ms - at
  }
}

/**
 * Where a scope's collector events go: the output, each step's end with the
 * time the step took, and the job `job` names where it is one; a store
 * refusing one is said, never the run's failure.
 */
export const sinkOf = (
  job: { readonly id: number; readonly events: JobEvents.Interface } | undefined
): CollectorRun.Sink => {
  const took = stepTimer()
  return (event) =>
  Effect.andThen(
    Console.log(lineOf(event, took(event))),
    job === undefined ? Effect.void : job.events.append(job.id, {
      subject: event.collector,
      phase: event.phase,
      clockMs: event.clock_ms,
      wallMs: event.wall_ms,
      message: event.message
    }).pipe(
      Effect.catchCause(() => Console.error(`[collector] job ${job.id}: the store refused the event ${event.phase} of ${event.collector}`))
    )
  )
}
