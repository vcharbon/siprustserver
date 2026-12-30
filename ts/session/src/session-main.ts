/**
 * The process of one session: `session-main.ts <start>`, `<start>` the JSON of
 * `protocol.ts` `Start`. It keeps the variables, answers on the socket of the
 * session's directory, and ends on a stop, on a SIGTERM or once idle; what its
 * calls and its modules hold is released first, then the processes its code
 * started end.
 */
import { NodeHttpServer, NodeRuntime, NodeServices } from "@effect/platform-node"
import { Liveness } from "@sip/toolchain/liveness"
import * as Cause from "effect/Cause"
import * as Deferred from "effect/Deferred"
import * as Duration from "effect/Duration"
import * as Effect from "effect/Effect"
import * as Exit from "effect/Exit"
import * as Layer from "effect/Layer"
import * as Ref from "effect/Ref"
import * as Schema from "effect/Schema"
import * as Semaphore from "effect/Semaphore"
import * as HttpRouter from "effect/unstable/http/HttpRouter"
import * as RpcSerialization from "effect/unstable/rpc/RpcSerialization"
import * as RpcServer from "effect/unstable/rpc/RpcServer"
import { createServer } from "node:http"
import { pathToFileURL } from "node:url"
import * as Evaluator from "./evaluator.ts"
import { untilIdle } from "./idle.ts"
import { MAX_WAIT_S, PATH, SessionRpc, type Start, StartLine } from "./protocol.ts"
import { SessionDirectory, type SessionRecord } from "./session-directory.ts"
import { SessionGroup } from "./session-group.ts"
import type { SessionModule } from "./session-module.ts"

const moduleAt = (file: string) =>
  Effect.promise(async () => {
    const { sessionModule } = (await import(pathToFileURL(file).href)) as { readonly sessionModule?: SessionModule }
    if (sessionModule === undefined) throw new Error(`${file} exports no sessionModule`)
    return sessionModule
  })

/** Writes to the process's log, past the capture of what the code prints. */
const logged = console.error.bind(console)

/** The record the process keeps of itself: `change` writes it anew. */
const recording = Effect.fn("SessionMain.recording")(function*(start: Start) {
  const ticks = yield* Liveness.ticksOf(process.pid)
  const first: SessionRecord = {
    id: start.id,
    pid: process.pid,
    ...(ticks === undefined ? {} : { ticks }),
    workspace: start.workspace,
    opened: yield* SessionDirectory.now,
    lanes: []
  }
  const record = yield* Ref.make(first)
  const oneWrite = yield* Semaphore.make(1)
  const change = (fields: Partial<SessionRecord>) =>
    Ref.updateAndGet(record, (before) => ({ ...before, ...fields })).pipe(
      Effect.flatMap((after) => SessionDirectory.write(start.directory, after)),
      oneWrite.withPermits(1)
    )
  return { change }
})

const listening = (directory: string, evaluator: Evaluator.Evaluator, called: (code: string) => Effect.Effect<void>, close: Effect.Effect<unknown>, id: string) => {
  const handlers = SessionRpc.toLayer({
    Evaluate: ({ code, wait }) => Effect.andThen(called(code), evaluator.evaluate(code, Duration.seconds(Math.min(wait, MAX_WAIT_S)))),
    Stop: ({ by, target }) =>
      target === id
        ? Effect.as(close, { session: id, target, said: `${id} closes`, names: [], sessionEnded: true })
        : evaluator.stop(target, by),
    Ping: () => Effect.void
  })
  return HttpRouter.serve(RpcServer.layerHttp({ group: SessionRpc, path: PATH, protocol: "http", disableTracing: true }), { disableLogger: true, disableListenLog: true }).pipe(
    Layer.provide([handlers, RpcSerialization.layerJson]),
    Layer.provide(NodeHttpServer.layer(createServer, { path: SessionDirectory.socketOf(directory), gracefulShutdownTimeout: "1 second" }))
  )
}

const session = Effect.fn("SessionMain.session")(function*(start: Start) {
  const services = yield* Effect.context<NodeServices.NodeServices>()
  const { change } = yield* recording(start)
  const record = (fields: Partial<SessionRecord>) =>
    Effect.provideContext(change(fields), services).pipe(
      Effect.catch((error) => Effect.sync(() => logged(`session.json is not written: ${error.message}`)))
    )
  const closed = (why: string) => Effect.flatMap(SessionDirectory.now, (at) => record({ closed: { at, why } }))
  const why = yield* Effect.scoped(Effect.gen(function*() {
    const modules = yield* Effect.forEach(start.modules, moduleAt)
    const evaluator = yield* Evaluator.make({ ...start, modules, holds: (lanes) => record({ lanes }) })
    process.on("uncaughtException", evaluator.stray)
    process.on("unhandledRejection", evaluator.stray)
    const stopped = yield* Deferred.make<string>()
    const called = (code: string) =>
      Effect.flatMap(SessionDirectory.now, (at) => record({ lastCall: { at, code: code.trim().split("\n")[0]! } }))
    yield* Layer.build(listening(start.directory, evaluator, called, Deferred.succeed(stopped, "stopped"), start.id))
    yield* Effect.orDie(change({}))
    return yield* Effect.raceFirst(Deferred.await(stopped), untilIdle(evaluator, Duration.millis(start.idle))).pipe(
      Effect.ensuring(evaluator.stopAll)
    )
  })).pipe(Effect.ensuring(SessionGroup.endStarted(start.directory)), Effect.onInterrupt(() => closed("its process was told to end")))
  yield* closed(why)
})

/** Ends the process whatever the agent's code left behind: a timer, an open socket. */
const teardown = <E, A>(exit: Exit.Exit<E, A>): void => process.exit(Exit.isSuccess(exit) || Cause.hasInterruptsOnly(exit.cause) ? 0 : 1)

process.setSourceMapsEnabled(true)

Schema.decodeUnknownEffect(StartLine)(process.argv[2]).pipe(
  Effect.flatMap(session),
  Effect.provide(NodeServices.layer),
  NodeRuntime.runMain({ teardown })
)
