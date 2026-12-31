/**
 * Who may touch a deployment's shared things at once.
 *
 * What is shared is the BOX, never the session tree: run bundles are named by
 * the store, cases by their content and a prep number comes from a sequence,
 * so no two commands write over each other's files. Two locks are left, and a
 * wait says which of the two it is:
 *
 * - **the needed lock** ({@link exclusive}) is on a thing two commands cannot
 *   use at once: an address a lane binds or drives, a build one host runs once
 *   at a time. It is named under the deployment's lock root (`Roots.locks`),
 *   outside every checkout, so two checkouts contend for it too;
 * - **the load limit** ({@link largeAlone}, {@link largeTogether}) keeps large
 *   replays from filling the box's memory together, and nothing else. It is a
 *   readers-writer lock that large replays alone take (`session.ts`).
 *
 * A readers-writer lock is writer-preferring: the writer's marker goes in
 * first and holds new readers off, then the readers already in are waited out.
 * A caller that will not wait is refused BY NAME, never queued silently.
 *
 * A lock whose holder is gone is stale and is broken with a line saying so:
 * a killed sweep never needs a human to un-wedge the next one.
 *
 * Taking a lock polls on the fiber; the caller's `watch` hears each blocker
 * as it changes, and `undefined` once the lock is taken or refused, so a
 * job's row can say whom it waits for. The blocker is printed as it changes,
 * then every {@link REPORT_MS}.
 */
import { Liveness } from "@sip/toolchain"
import * as Console from "effect/Console"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as path from "node:path"
import { Roots } from "./deployment/index.js"

/** The lock, taken: releasing is idempotent, so a double release is harmless. */
export interface Taken {
  readonly release: Effect.Effect<void>
}

/** The lock, refused: `held` names who has it and since when. */
export interface Held {
  readonly held: string
}

/** How long a caller waits for the one in its way. Zero refuses on the spot. */
export interface Patience {
  readonly waitMs: number
}

/** Long enough for a full-corpus replay to finish ahead of the next one queued for its lane. */
export const DEFAULT_WAIT_MS = 900_000

/** Who hears whom a caller waits for, and `undefined` once it stops waiting. */
export type Watch = (who: string | undefined) => Effect.Effect<void>

const unwatched: Watch = () => Effect.void

const POLL_MS = 500
export const REPORT_MS = 15_000

interface Holder {
  readonly pid: number
  readonly since: string
  readonly what: string
}

type Requirements = FileSystem.FileSystem | Roots.Service

/** The holder a lock file names; undefined where it names none readable. */
const holderOf = Effect.fn("Locks.holderOf")(function*(file: string) {
  const fs = yield* FileSystem.FileSystem
  const text = yield* fs.readFileString(file).pipe(Effect.orElseSucceed(() => undefined))
  if (text === undefined) return undefined
  const held = yield* Effect.try(() => JSON.parse(text) as Partial<Holder>).pipe(Effect.orElseSucceed(() => undefined))
  if (held === undefined || typeof held.pid !== "number") return undefined
  return { pid: held.pid, since: String(held.since), what: String(held.what) } satisfies Holder
})

/** Who holds `file` right now — a dead or unreadable holder swept out on the way past. */
const liveHolder = Effect.fn("Locks.liveHolder")(function*(file: string) {
  const fs = yield* FileSystem.FileSystem
  if (!(yield* fs.exists(file).pipe(Effect.orElseSucceed(() => false)))) return undefined
  const holder = yield* holderOf(file)
  if (holder !== undefined && (yield* Liveness.alive(holder.pid))) return holder
  yield* Console.warn(
    `[lock] breaking a stale lock on ${file}` +
      (holder === undefined ? " (unreadable)" : ` — pid ${holder.pid} is gone`)
  )
  yield* fs.remove(file, { force: true }).pipe(Effect.ignore)
  return undefined
})

/** `holder` as a wait or a refusal names it. */
const named = (holder: Holder): string => `pid ${holder.pid} (${holder.what}, since ${holder.since})`

/** The lock on `file`, released by removing it. */
const takenOn = (fs: FileSystem.FileSystem, file: string): Taken => ({
  release: fs.remove(file, { force: true }).pipe(Effect.ignore)
})

/** Tells one process's drafts apart. */
let drafts = 0

/** A holder's draft beside the lock it is written for; never a `.json` a reader scan reads. */
const draftOf = (file: string): string => `${file}.${process.pid}.${++drafts}.draft`

/**
 * Take `file`, or say who has it. The holder is written whole to a draft of
 * its own, then hard-linked into place — the link fails where the file
 * exists — so two callers racing for one lock cannot both win it, and no
 * reader ever finds a holder's file half written. `thing` is what a refusal
 * calls what the file locks.
 */
const claim = Effect.fn("Locks.claim")(function*(file: string, what: string, now: string, thing: string = file) {
  const fs = yield* FileSystem.FileSystem
  yield* fs.makeDirectory(path.dirname(file), { recursive: true }).pipe(Effect.ignore)
  const draft = draftOf(file)
  const written = yield* fs.writeFileString(
    draft,
    `${JSON.stringify({ pid: process.pid, since: now, what } satisfies Holder)}\n`
  ).pipe(Effect.result)
  if (written._tag === "Failure") return { held: `${file} could not be locked: ${written.failure.message}` } as Taken | Held
  const linked = fs.link(draft, file).pipe(Effect.as(true), Effect.orElseSucceed(() => false))
  return yield* Effect.gen(function*() {
    if (yield* linked) return takenOn(fs, file) as Taken | Held
    const holder = yield* liveHolder(file)
    if (holder !== undefined) return { held: `${thing}, held by ${named(holder)}` } satisfies Held
    if (yield* linked) return takenOn(fs, file)
    return { held: `${file} could not be locked` } satisfies Held
  }).pipe(Effect.ensuring(fs.remove(draft, { force: true }).pipe(Effect.ignore)))
})

/**
 * Attempt until nothing is in the way or the patience runs out, sleeping on
 * the fiber between attempts. Answers the blocker it gave up on, so a refusal
 * always names whom it waited for, and `undefined` on success; `watch` hears
 * that the wait ended however it did, an interruption included.
 */
const waitFor = <R>(
  attempt: Effect.Effect<string | undefined, never, R>,
  patience: Patience,
  watch: Watch
): Effect.Effect<string | undefined, never, R> =>
  Effect.suspend(() => {
    const started = Date.now()
    let said = started
    let last: string | undefined
    const wait = Effect.gen(function*() {
      for (;;) {
        const who = yield* attempt
        if (who === undefined || Date.now() - started >= patience.waitMs) return who
        const changed = who !== last
        if (changed) {
          last = who
          yield* watch(who)
        }
        if (changed || Date.now() - said >= REPORT_MS) {
          said = Date.now()
          yield* Console.log(`[lock] waiting for ${who}`)
        }
        yield* Effect.sleep(POLL_MS)
      }
    })
    return Effect.ensuring(wait, Effect.suspend(() => (last === undefined ? Effect.void : watch(undefined))))
  })

/**
 * What `attempt` takes, waited for as {@link waitFor} does, or who holds it.
 * Each attempt is uninterruptible and what it took is given back where the
 * take is interrupted, so an interrupted take holds nothing, wherever the
 * interruption lands. `unnamed` is said of a refusal naming nobody.
 */
const takenOf = <R>(
  attempt: Effect.Effect<Taken | Held, never, R>,
  patience: Patience,
  watch: Watch,
  unnamed: string
): Effect.Effect<Taken | Held, never, R> =>
  Effect.suspend(() => {
    let taken: Taken | undefined
    const attempted = Effect.map(attempt, (outcome) => {
      if ("held" in outcome) return outcome.held
      taken = outcome
      return undefined
    })
    return waitFor(Effect.uninterruptible(attempted), patience, watch).pipe(
      Effect.map((blocked): Taken | Held => taken ?? { held: blocked ?? unnamed }),
      Effect.onInterrupt(() => taken?.release ?? Effect.void)
    )
  })

/** Where the load limit's holders live, under the deployment's lock root, so two checkouts share one box. */
const limitDir: Effect.Effect<string, Roots.RootsUnstated, Roots.Service> = Effect.map(
  Effect.flatMap(Roots.Service, (roots) => roots.locks),
  (root) => path.join(root, "load-limit.d")
)

const writerFile = (dir: string): string => path.join(dir, "writer.json")
const readerDir = (dir: string): string => path.join(dir, "readers")

/** The load limit held alone by `holder`, as whoever it keeps waiting names it. */
const heldAlone = (holder: Holder): string => `memory: a large replay runs, ${named(holder)}`

/** The live large replays sharing the load limit, the dead ones swept out on the way past. */
const readers = Effect.fn("Locks.readers")(function*(dir: string) {
  const fs = yield* FileSystem.FileSystem
  const entries = yield* fs.readDirectory(readerDir(dir)).pipe(Effect.orElseSucceed(() => [] as Array<string>))
  const live: Array<Holder> = []
  for (const entry of entries.filter((name) => name.endsWith(".json"))) {
    const holder = yield* liveHolder(path.join(readerDir(dir), entry))
    if (holder !== undefined) live.push(holder)
  }
  return live as ReadonlyArray<Holder>
})

/** The time a holder states it took the lock. */
const stamp = (): string => new Date().toISOString()

/**
 * Alone: the writer marker first — which stops the next reader — then the
 * readers already in are waited out. A wait that runs out gives the marker
 * back, so a refused caller leaves the thing exactly as it found it.
 */
const takeAlone = Effect.fn("Locks.takeAlone")(function*(
  dir: string,
  what: string,
  patience: Patience,
  watch: Watch
) {
  const now = stamp()
  const marker = yield* takenOf(
    Effect.gen(function*() {
      const writer = yield* liveHolder(writerFile(dir))
      if (writer !== undefined) return { held: heldAlone(writer) }
      return yield* claim(writerFile(dir), what, now)
    }),
    patience,
    watch,
    `the load limit under ${dir} could not be taken`
  )
  if ("held" in marker) return marker
  const busy = yield* waitFor(
    Effect.map(readers(dir), (live) =>
      live.length === 0
        ? undefined
        : `memory: ${live.length} large replay(s) run, ${live.map(named).join(", ")}`),
    patience,
    watch
  ).pipe(Effect.onInterrupt(() => marker.release))
  if (busy !== undefined) {
    yield* marker.release
    return { held: busy } as Taken | Held
  }
  return marker as Taken | Held
})

/** Tells one process's readers apart, for a caller that takes more than one. */
let seq = 0

/**
 * With the others: many at once, and none while somebody holds it alone. A
 * writer that takes it between the look and the claim WINS it — the reader
 * backs out rather than run under a thing being rewritten beneath it.
 */
const takeWithOthers = Effect.fn("Locks.takeWithOthers")(function*(
  dir: string,
  what: string,
  patience: Patience,
  watch: Watch
) {
  const now = stamp()
  const file = path.join(readerDir(dir), `${process.pid}.${++seq}.json`)
  return yield* takenOf(
    Effect.gen(function*() {
      const writer = yield* liveHolder(writerFile(dir))
      if (writer !== undefined) return { held: heldAlone(writer) }
      const claimed = yield* claim(file, what, now)
      if ("held" in claimed) return claimed
      const raced = yield* liveHolder(writerFile(dir))
      if (raced === undefined) return claimed
      yield* claimed.release
      return { held: heldAlone(raced) }
    }),
    patience,
    watch,
    `the load limit under ${dir} could not be shared`
  )
})

/** The load limit taken ALONE, for a large replay on a real clock: no other large one runs beside it. */
export const largeAlone = (
  what: string,
  patience: Patience,
  watch: Watch = unwatched
): Effect.Effect<Taken | Held, Roots.RootsUnstated, Requirements> =>
  Effect.flatMap(limitDir, (dir) => takeAlone(dir, what, patience, watch))

/** The load limit SHARED, for a large simulated replay: many at once, and none while a large real-clock one runs. */
export const largeTogether = (
  what: string,
  patience: Patience,
  watch: Watch = unwatched
): Effect.Effect<Taken | Held, Roots.RootsUnstated, Requirements> =>
  Effect.flatMap(limitDir, (dir) => takeWithOthers(dir, what, patience, watch))

/**
 * The needed lock on one thing of the box, by name: a build, an address. Named
 * under the lock root, so two checkouts queue for the same ports rather than
 * fight over them. A wait and a refusal call it `thing`, its file where
 * unstated.
 */
export const exclusive = (
  name: string,
  what: string,
  patience: Patience,
  watch: Watch = unwatched,
  thing?: string
): Effect.Effect<Taken | Held, Roots.RootsUnstated, Requirements> =>
  Effect.gen(function*() {
    const root = yield* Effect.flatMap(Roots.Service, (roots) => roots.locks)
    const file = path.join(root, `${name}.json`)
    return yield* takenOf(claim(file, what, stamp(), thing), patience, watch, `${file} could not be locked`)
  })

/** Who holds the needed lock `name`, as a wait names it; undefined where nobody does. */
export const heldBy = (name: string): Effect.Effect<string | undefined, Roots.RootsUnstated, Requirements> =>
  Effect.gen(function*() {
    const root = yield* Effect.flatMap(Roots.Service, (roots) => roots.locks)
    const holder = yield* liveHolder(path.join(root, `${name}.json`))
    return holder === undefined ? undefined : named(holder)
  })

/** Whether a take came back as the lock rather than a refusal. */
export const isTaken = (outcome: Taken | Held): outcome is Taken => "release" in outcome
