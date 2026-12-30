/**
 * The client of the sessions under one root: it opens a session as a detached
 * process, which outlives it, and calls or stops any session by its id.
 */
import { NodeHttpClient, Undici } from "@effect/platform-node"
import { Detached } from "@sip/toolchain/detached"
import * as Duration from "effect/Duration"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Layer from "effect/Layer"
import * as Option from "effect/Option"
import * as Schema from "effect/Schema"
import * as RpcClient from "effect/unstable/rpc/RpcClient"
import type { RpcClientError } from "effect/unstable/rpc/RpcClientError"
import * as RpcSerialization from "effect/unstable/rpc/RpcSerialization"
import { createRequire } from "node:module"
import { fileURLToPath, pathToFileURL } from "node:url"
import type { Stopped } from "./answer.ts"
import { DEFAULT_WAIT_S, MAX_WAIT_S, PATH, SessionRpc, StartLine } from "./protocol.ts"
import { SessionDirectory, type SessionRecord } from "./session-directory.ts"
import { SessionBlocked, SessionEnded, SessionNotOpened, SessionUnknown, SessionUnreached } from "./session-errors.ts"
import { SessionGroup } from "./session-group.ts"

export interface OpenOptions {
  /** The directory the code's relative imports resolve from. */
  readonly workspace: string
  /** The files of the modules the session serves beside the general functions, absolute, each exporting a `sessionModule`. */
  readonly modules?: ReadonlyArray<string>
  /** How long the session stays with no call and nothing running. */
  readonly idle?: Duration.Input
  /** What the modules read as `SessionHost.options`. */
  readonly options?: Readonly<Record<string, string>>
  /** The session's id, which no running session has; one of its own by default. */
  readonly id?: string
}

export const DEFAULT_IDLE: Duration.Input = "8 hours"

/** The bounds of a stop, and of the silence that tells a blocked process. */
export interface Bounds {
  /** The time a process that is not blocked takes to answer, at most. */
  readonly answers: Duration.Input
  /** The time a stop takes, at most: what the calls and the modules clean up. */
  readonly stops: Duration.Input
}

export const BOUNDS: Bounds = { answers: "10 seconds", stops: "30 seconds" }

const shownTime = (time: Duration.Input): string => Duration.format(Duration.fromInputUnsafe(time))

/** The time a session takes to open at most, its modules made. */
const OPENS: Duration.Input = "2 minutes"

const NEW_SESSION = "Open a new session: leave the session id out."

/** One process: node with tsx's loader, no wrapper beside it. */
const command = (start: string): ReadonlyArray<string> => [
  process.execPath,
  "--disable-warning=ExperimentalWarning",
  "--import",
  pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href,
  fileURLToPath(new URL("./session-main.ts", import.meta.url)),
  start
]

const notOpened = (detail: string, next = "Read the log it names, or the message, and open it again.") => new SessionNotOpened({ detail, next })

/** The record of the session served from `directory`, once its process answers. */
const served = Effect.fn("SessionClient.served")(function*(directory: string, log: string) {
  const fs = yield* FileSystem.FileSystem
  for (;;) {
    const record = yield* SessionDirectory.recorded(directory)
    if (record !== undefined) return record
    if ((yield* Detached.exitOf(directory)) !== undefined) {
      const text = yield* fs.readFileString(log).pipe(Effect.orElseSucceed(() => ""))
      return yield* notOpened(`its process ended at once. ${log} ends with:\n${Detached.unstamped(text).trim().split("\n").slice(-15).join("\n")}`)
    }
    yield* Effect.sleep("20 millis")
  }
})

/** Opens a session under `root` and answers its record. The directories of sessions ended for more than 7 days are removed. */
export const open = Effect.fn("SessionClient.open")(function*(root: string, options: OpenOptions) {
  const fs = yield* FileSystem.FileSystem
  const workspace = yield* fs.realPath(options.workspace).pipe(
    Effect.mapError((error) => notOpened(`the workspace ${options.workspace} does not read: ${error.message}`, "Name a directory that exists."))
  )
  const id = options.id ?? (yield* SessionDirectory.freeId(root))
  const directory = SessionDirectory.directoryOf(root, id)
  if (yield* Detached.running(directory)) return yield* notOpened(`a session ${id} already runs`, "Call that one, or stop it first.")
  yield* SessionDirectory.removeOld(root)
  yield* fs.remove(SessionDirectory.socketOf(directory), { force: true }).pipe(Effect.mapError((error) => notOpened(error.message)))
  const start = yield* Schema.encodeEffect(StartLine)({
    id,
    directory,
    workspace,
    modules: options.modules ?? [],
    idle: Duration.toMillis(options.idle ?? DEFAULT_IDLE),
    options: options.options ?? {}
  }).pipe(Effect.orDie)
  const launched = yield* Detached.launch(directory, command(start), { cwd: workspace }).pipe(Effect.mapError((error) => notOpened(error.message)))
  const record = yield* served(directory, launched.log).pipe(Effect.timeoutOption(OPENS))
  if (Option.isSome(record)) return record.value
  yield* SessionGroup.endAll(directory)
  return yield* notOpened(`its process was not ready within ${shownTime(OPENS)}. Its log: ${launched.log}`)
})

/** The record of the session that runs under `directory`, once it is open; undefined once nothing runs there. */
const serving = Effect.fn("SessionClient.serving")(function*(directory: string) {
  for (;;) {
    const record = yield* SessionDirectory.recorded(directory)
    if (record !== undefined && (yield* SessionDirectory.alive(record))) return record
    if (!(yield* Detached.running(directory))) return undefined
    yield* Effect.sleep("50 millis")
  }
})

/** Ends what a session that died without closing left running; one that closed has ended it itself. */
const endLeft = Effect.fn("SessionClient.endLeft")(function*(directory: string) {
  if ((yield* SessionDirectory.recorded(directory))?.closed === undefined) yield* SessionGroup.endStarted(directory)
})

/**
 * The running session `id` of `root`, one that another client is opening
 * included. Where none runs it is opened with `options`, once what an earlier
 * one left has ended.
 */
export const standing = Effect.fn("SessionClient.standing")(function*(root: string, id: string, options: OpenOptions) {
  const directory = SessionDirectory.directoryOf(root, id)
  const found = yield* serving(directory).pipe(Effect.timeoutOption(OPENS))
  if (Option.isNone(found)) yield* SessionGroup.endAll(directory)
  else if (found.value !== undefined) return found.value
  yield* endLeft(directory)
  return yield* open(root, { ...options, id })
})

/** An id no session of `root` has. */
export const freeId = SessionDirectory.freeId

/** The sessions of `root`, the ended ones of the last days included. */
export const list = SessionDirectory.list

/** The sessions of `root` whose process runs. */
export const running = Effect.fn("SessionClient.running")(function*(root: string) {
  return yield* Effect.filter(yield* list(root), SessionDirectory.alive)
})

/** Whether the session `id` of `root` runs no more: its process is gone, or its directory. One whose record does not read may run. */
export const gone = Effect.fn("SessionClient.gone")(function*(root: string, id: string) {
  const fs = yield* FileSystem.FileSystem
  const directory = SessionDirectory.directoryOf(root, id)
  const record = yield* SessionDirectory.recorded(directory)
  if (record !== undefined) return !(yield* SessionDirectory.alive(record))
  return !(yield* fs.exists(directory).pipe(Effect.orElseSucceed(() => true)))
})

const endedOf = (record: SessionRecord): SessionEnded => {
  const how = record.closed === undefined ? "its process died" : `it closed at ${record.closed.at} (${record.closed.why})`
  const last = record.lastCall === undefined ? "It was never called." : `Its last call came at ${record.lastCall.at}: \`${record.lastCall.code}\`.`
  return new SessionEnded({ id: record.id, detail: `${how}. ${last}`, next: NEW_SESSION })
}

const blockedOf = (id: string) => new SessionBlocked({ id, next: `Stop it: its process is killed if it is blocked, its variables lost. The target is "${id}".` })

/** A client of the process that serves `directory`, for the length of its scope. */
const clientOf = (directory: string) => {
  const dispatcher = Layer.effect(NodeHttpClient.Dispatcher)(
    Effect.acquireRelease(
      Effect.sync(() => new Undici.Agent({ connect: { socketPath: SessionDirectory.socketOf(directory) } })),
      (agent) => Effect.promise(() => agent.destroy())
    )
  )
  const protocol = RpcClient.layerProtocolHttp({ url: `http://session${PATH}` }).pipe(
    Layer.provide(NodeHttpClient.layerUndiciNoDispatcher),
    Layer.provide([dispatcher, RpcSerialization.layerJson])
  )
  return Effect.flatMap(Layer.build(protocol), (context) => Effect.provideContext(RpcClient.make(SessionRpc, { disableTracing: true }), context))
}

type Client = Effect.Success<ReturnType<typeof clientOf>>

/** The sessions of `root` that run, a line each with its last call, the latest first. */
const runningTold = Effect.fn("SessionClient.runningTold")(function*(root: string) {
  const all = (yield* running(root)).toSorted((one, other) => (other.lastCall?.at ?? other.opened).localeCompare(one.lastCall?.at ?? one.opened))
  if (all.length === 0) return "No session runs."
  return ["The sessions that run:", ...all.map(({ id, lastCall }) => `${id}, ${lastCall === undefined ? "never called" : `last called at ${lastCall.at}: \`${lastCall.code}\``}`)].join("\n")
})

/** The live session `id` of `root`, or why there is none. */
const live = Effect.fn("SessionClient.live")(function*(root: string, id: string) {
  const record = yield* SessionDirectory.recorded(SessionDirectory.directoryOf(root, id))
  if (record === undefined) return yield* new SessionUnknown({ id, next: `${NEW_SESSION} ${yield* runningTold(root)}` })
  if (!(yield* SessionDirectory.alive(record))) return yield* endedOf(record)
  return record
})

/** `ask` answered by the session `id`, `None` where `bound` passed first. A process that ended meanwhile is told as ended. */
const asked = <A, E, R>(root: string, id: string, bound: Duration.Input, ask: (client: Client) => Effect.Effect<A, E, R>) =>
  Effect.scoped(
    Effect.gen(function*() {
      yield* live(root, id)
      const client = yield* clientOf(SessionDirectory.directoryOf(root, id))
      return yield* ask(client).pipe(Effect.timeoutOption(bound))
    })
  )

/** Whether the process of `record` ends within `bound`. */
const ends = (record: SessionRecord, bound: Duration.Input) =>
  Effect.gen(function*() {
    while (yield* SessionDirectory.alive(record)) yield* Effect.sleep("50 millis")
  }).pipe(Effect.timeoutOption(bound), Effect.map(Option.isSome))

/** Why the connection to `id` dropped: its process is ending, waited for and told as ended, else it could not be reached. */
const lost = (root: string, id: string) => (error: RpcClientError) =>
  Effect.gen(function*() {
    const record = yield* live(root, id)
    if (yield* ends(record, "10 seconds")) return yield* endedOf((yield* SessionDirectory.recorded(SessionDirectory.directoryOf(root, id))) ?? record)
    return yield* new SessionUnreached({ id, detail: error.message, next: `Call it again: \`calls()\` says whether the code ran. Where it stays unreached, stop it: the target is "${id}".` })
  })

/**
 * The session's answer to `code`, within `wait` seconds and the time a
 * process takes to answer. The code goes on whatever becomes of this client.
 */
export const evaluate = Effect.fn("SessionClient.evaluate")(function*(
  root: string,
  id: string,
  code: string,
  options: { readonly wait?: number; readonly answers?: Duration.Input } = {}
) {
  const wait = Math.min(options.wait ?? DEFAULT_WAIT_S, MAX_WAIT_S)
  const bound = Duration.sum(Duration.seconds(wait), Duration.fromInputUnsafe(options.answers ?? "8 seconds"))
  const answer = yield* asked(root, id, bound, (client) => client.Evaluate({ code, wait })).pipe(
    Effect.catchTag("RpcClientError", lost(root, id))
  )
  return Option.isSome(answer) ? answer.value : yield* blockedOf(id)
})

const killedOf = (id: string, target: string, why: string): Stopped => ({
  session: id,
  target,
  said: `${id} ${why}: its process is killed and its variables are lost`,
  names: [],
  sessionEnded: true
})

/** The process of the session of `record` killed, then what its code had started and left in its group. */
const killed = Effect.fn("SessionClient.killed")(function*(root: string, record: SessionRecord, target: string, why: string) {
  yield* Effect.sync(() => process.kill(record.pid, "SIGKILL")).pipe(Effect.catchDefect(() => Effect.void))
  yield* ends(record, "10 seconds")
  yield* SessionGroup.endStarted(SessionDirectory.directoryOf(root, record.id))
  return killedOf(record.id, target, why)
})

/**
 * Stops `target`, a running call of the session `id` or the session itself.
 * A process that does not answer, or cannot be reached, is killed, and the
 * answer says that the session ended with it. What a session that had died
 * left running is ended too.
 */
export const stop = Effect.fn("SessionClient.stop")(function*(root: string, id: string, target: string, bounds: Bounds = BOUNDS) {
  const directory = SessionDirectory.directoryOf(root, id)
  if ((yield* SessionDirectory.recorded(directory)) === undefined && (yield* Detached.running(directory))) {
    yield* SessionGroup.endAll(directory)
    return killedOf(id, target, "was not open yet")
  }
  const record = yield* live(root, id).pipe(Effect.tapErrorTag("SessionEnded", () => endLeft(directory)))
  const unanswered = yield* asked(root, id, bounds.answers, (client) => client.Ping()).pipe(
    Effect.map((answer) => (Option.isNone(answer) ? `did not answer within ${shownTime(bounds.answers)}` : undefined)),
    Effect.catchTag("RpcClientError", lost(root, id)),
    Effect.catchTag("SessionUnreached", () => Effect.succeed("could not be reached"))
  )
  if (unanswered !== undefined) return yield* killed(root, record, target, unanswered)
  const closed: Stopped = { session: id, target, said: `${id} is closed`, names: [], sessionEnded: true }
  const stopped = yield* asked(root, id, bounds.stops, (client) => client.Stop({ target })).pipe(
    Effect.catchTag("RpcClientError", lost(root, id)),
    Effect.catchTag("SessionEnded", (ended) => (target === id ? Effect.succeed(Option.some(closed)) : Effect.fail(ended)))
  )
  if (Option.isNone(stopped)) return yield* killed(root, record, target, `did not stop ${target} within ${shownTime(bounds.stops)}`)
  if (!stopped.value.sessionEnded) return stopped.value
  if (yield* ends(record, bounds.stops)) return closed
  return yield* killed(root, record, target, `did not close within ${shownTime(bounds.stops)}`)
})

/**
 * Asks the session `id`, for `by`, to give back `target`, which it holds;
 * answers what it said, `None` where it did not answer within `bound`. The
 * session goes on, whatever comes of it.
 */
export const giveBack = Effect.fn("SessionClient.giveBack")(function*(root: string, id: string, target: string, by: string, bound: Duration.Input) {
  const stopped = yield* asked(root, id, bound, (client) => client.Stop({ target, by })).pipe(
    Effect.catchTag("RpcClientError", lost(root, id))
  )
  return Option.map(stopped, ({ said }) => said)
})

export * as SessionClient from "./session-client.ts"
