/**
 * The lanes that sessions keep standing between two runs. Such a lane is not
 * locked: its session states it in a record beside the locks, and whoever
 * takes one of its addresses asks the session to give it back, then waits
 * until what stood is down. What a session that died left standing on any lane
 * is ended by whoever next takes a lane or asks which stand. A session's run
 * holds the lane's locks from its first call to the end of its last; a job
 * from before its system stands until it is down.
 */
import { SessionClient } from "@sip/session/session-client"
import { Liveness } from "@sip/toolchain"
import * as Clock from "effect/Clock"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Option from "effect/Option"
import * as Schema from "effect/Schema"
import * as path from "node:path"
import { Roots } from "./deployment/index.js"
import type * as Locks from "./locks.js"

const Process = Schema.Struct({ pid: Schema.Number, ticks: Schema.optionalKey(Schema.String) })
type Process = typeof Process.Type

export const Standing = Schema.Struct({
  /** The session, and the root its directory and its socket are under. */
  session: Schema.String,
  root: Schema.String,
  lane: Schema.String,
  /** The names of the locks a run on the lane takes. */
  locks: Schema.Array(Schema.String),
  since: Schema.String,
  /** The batch process first: it ends its calls, then itself, once its session died. The system next, where the session stood it. */
  processes: Schema.Array(Process)
})
export interface Standing extends Schema.Schema.Type<typeof Standing> {}

/** A lane its session did not give back: who keeps it, and since when. */
export class Kept extends Schema.TaggedError<Kept>()("StandingLanes.Kept", { detail: Schema.String }) {}

/** Whose lane it is. */
export type Owner = Pick<Standing, "session" | "lane">

const Json = Schema.fromJsonString(Standing)

const DIR = "standing"

const dirOf = Effect.map(Effect.flatMap(Roots.Service, (roots) => roots.locks), (root) => path.join(root, DIR))

/** `standing` recorded for the caller's scope, its processes named by pid. */
export const recorded = (standing: Omit<Standing, "processes" | "since">, pids: ReadonlyArray<number>) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    const dir = yield* dirOf
    const file = path.join(dir, `${standing.session}.${standing.lane}.json`)
    const processes = yield* Effect.forEach(pids, (pid) =>
      Effect.map(Liveness.ticksOf(pid), (ticks): Process => ({ pid, ...(ticks === undefined ? {} : { ticks }) })))
    const since = new Date(yield* Clock.currentTimeMillis).toISOString()
    const text = yield* Effect.orDie(Schema.encodeEffect(Json)({ ...standing, since, processes }))
    yield* Effect.acquireRelease(
      Effect.gen(function*() {
        yield* fs.makeDirectory(dir, { recursive: true })
        yield* fs.writeFileString(`${file}.draft`, `${text}\n`)
        yield* fs.rename(`${file}.draft`, file)
      }),
      () => Effect.ignore(fs.remove(file, { force: true }))
    )
  })

/** Every lane that stands so, by its record's file. */
const read = Effect.fn("StandingLanes.read")(function*() {
  const fs = yield* FileSystem.FileSystem
  const dir = yield* dirOf
  const names = yield* fs.readDirectory(dir).pipe(Effect.orElseSucceed(() => [] as Array<string>))
  const found = yield* Effect.forEach(names.filter((name) => name.endsWith(".json")).sort(), (name) => {
    const file = path.join(dir, name)
    return fs.readFileString(file).pipe(
      Effect.flatMap(Schema.decodeUnknownEffect(Json)),
      Effect.map((standing) => ({ file, standing })),
      Effect.option
    )
  })
  return found.flatMap(Option.toArray)
})

/** How long a session's processes have to end by themselves, then on a SIGTERM: a batch process hangs its calls up in 12 s, a system lets go of its own in 10 s. */
const ENDS = "15 seconds"

/** How long a session takes to give a lane back at most: its calls hung up, its batch process and its system ended. */
const GIVES_BACK = "45 seconds"

const running = (processes: ReadonlyArray<Process>) =>
  Effect.filter(processes, ({ pid, ticks }) => Liveness.recordedAlive({ pid, ticks }))

const gone = (processes: ReadonlyArray<Process>) =>
  Effect.gen(function*() {
    while ((yield* running(processes)).length > 0) yield* Effect.sleep("50 millis")
  })

const signalled = (processes: ReadonlyArray<Process>, signal: NodeJS.Signals) =>
  Effect.flatMap(running(processes), Effect.forEach(({ pid }) => Effect.ignore(Effect.try(() => process.kill(pid, signal)))))

/** Ends what the dead session of `standing` left, its batch process by itself first. */
const ended = Effect.fn("StandingLanes.ended")(function*({ processes }: Standing) {
  yield* gone(processes.slice(0, 1)).pipe(Effect.timeoutOption(ENDS))
  yield* signalled(processes, "SIGTERM")
  yield* gone(processes).pipe(Effect.timeoutOption(ENDS))
  yield* signalled(processes, "SIGKILL")
  yield* gone(processes).pipe(Effect.timeoutOption(ENDS))
})

const isOf = ({ lane, session }: Standing, owner: Owner | undefined): boolean => session === owner?.session && lane === owner.lane

/** Ends what the sessions that died left standing, and removes their records; `told` hears of each wait. The lane of `mine` is left. */
const cleared = Effect.fn("StandingLanes.cleared")(function*(mine: Owner | undefined, told: Locks.Watch) {
  const fs = yield* FileSystem.FileSystem
  const left = yield* Effect.filter(yield* read(), ({ standing }) =>
    isOf(standing, mine) ? Effect.succeed(false) : SessionClient.gone(standing.root, standing.session))
  if (left.length === 0) return
  yield* told(`the end of what a dead session left: ${left.map(({ standing }) => `the lane ${standing.lane} of ${standing.session}`).join(", ")}`)
  yield* Effect.forEach(left, ({ file, standing }) => Effect.andThen(ended(standing), Effect.ignore(fs.remove(file, { force: true }))), {
    concurrency: "unbounded",
    discard: true
  }).pipe(Effect.ensuring(told(undefined)))
})

const untold: Locks.Watch = () => Effect.void

/** The lanes that stand on one of `locks`, each its session's to give back. */
export const on = Effect.fn("StandingLanes.on")(function*(locks: ReadonlyArray<string>) {
  yield* cleared(undefined, untold)
  return (yield* read()).map(({ standing }) => standing).filter((one) => one.locks.some((name) => locks.includes(name)))
})

/** `standing` given back to `by`, its processes gone: undefined, or why its session did not. */
const askedBack = (standing: Standing, by: string) =>
  SessionClient.giveBack(standing.root, standing.session, `lane:${standing.lane}`, by, GIVES_BACK).pipe(
    Effect.flatMap((said) => Option.isNone(said) ? Effect.succeedNone : Effect.timeoutOption(gone(standing.processes), GIVES_BACK)),
    Effect.map(Option.match({
      onNone: () => `session ${standing.session} did not give it back within ${GIVES_BACK}`,
      onSome: () => undefined
    })),
    Effect.catchTags({
      SessionEnded: () => ended(standing),
      SessionUnknown: () => ended(standing),
      SessionUnreached: (error) => Effect.succeed(`session ${standing.session} is not reached: ${error.message}`),
      NothingToStop: () => ended(standing)
    })
  )

/**
 * The lanes that stand on one of `locks`, which the caller holds, given back:
 * `by` is told to their sessions, and `watch` hears whom the wait is for. Its
 * own lane, `mine`, is left. What dead sessions left of any other lane is
 * ended first. Fails with who keeps a lane, and since when.
 */
export const givenBack = Effect.fn("StandingLanes.givenBack")(function*(
  locks: ReadonlyArray<string>,
  by: string,
  mine: Owner | undefined,
  watch: Locks.Watch | undefined
) {
  const fs = yield* FileSystem.FileSystem
  const told = watch ?? untold
  yield* cleared(mine, told)
  for (const { file, standing } of yield* read()) {
    const { lane, session } = standing
    if (!standing.locks.some((name) => locks.includes(name)) || isOf(standing, mine)) continue
    yield* told(`session ${session} to give back the lane ${lane}`)
    const kept = yield* askedBack(standing, by).pipe(Effect.ensuring(told(undefined)))
    if (kept !== undefined) return yield* new Kept({ detail: `lane ${lane}, kept standing since ${standing.since}: ${kept}` })
    yield* Effect.ignore(fs.remove(file, { force: true }))
  }
})

export * as StandingLanes from "./standing-lanes.js"
