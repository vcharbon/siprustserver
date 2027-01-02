/**
 * A session's TypeScript, in the process that keeps its variables: each call
 * is checked, then runs as a fiber of the session, and is answered when it
 * ends or when its wait does. A caller that goes away stops nothing.
 */
import * as Clock from "effect/Clock"
import * as Duration from "effect/Duration"
import * as Effect from "effect/Effect"
import * as Exit from "effect/Exit"
import * as Fiber from "effect/Fiber"
import * as Option from "effect/Option"
import * as Scope from "effect/Scope"
import * as path from "node:path"
import { type Answer, NothingToStop, type RejectedError, type Stopped } from "./answer.ts"
import { BoundedText } from "./bounded-text.ts"
import { type Call, Calls } from "./calls.ts"
import { captured } from "./captured-console.ts"
import { type Carried, type Checked, Checker, PRELUDE } from "./checker.ts"
import { compiled } from "./compiled.ts"
import { failureOf, resultOf } from "./failure.ts"
import { withAgentFrames } from "./frames.ts"
import { general } from "./general.ts"
import { examplesText, helpText, type Served } from "./help.ts"
import * as ModuleLoads from "./module-loads.ts"
import { moduleTexts } from "./module-text.ts"
import { type SessionHost, type SessionModule, StartedJob, type StopOf } from "./session-module.ts"
import { limited, limitedErrors, shown } from "./shown.ts"
import { positionOf, read, type Read } from "./snippet.ts"
import { surfaceText } from "./surface-text.ts"

/** How long a stop waits for what the stopped code cleans up. */
export const CLEAN_UP: Duration.Input = "20 seconds"

export interface Options {
  readonly id: string
  readonly directory: string
  /** The workspace's root, absolute, its links followed. */
  readonly workspace: string
  readonly modules: ReadonlyArray<SessionModule>
  /** What the modules read as `SessionHost.options`. */
  readonly options?: Readonly<Record<string, string>>
  /** Called with the lanes a module states it holds. */
  readonly holds: (lanes: ReadonlyArray<string>) => Effect.Effect<void>
  readonly cleanUp?: Duration.Input
}

export interface Evaluator {
  readonly evaluate: (code: string, wait: Duration.Input) => Effect.Effect<Answer>
  /** Stops a running call, its fiber interrupted, or what a module holds, `by` naming who asks for it; what they clean up is waited for. */
  readonly stop: (target: string, by?: string) => Effect.Effect<Stopped, NothingToStop>
  /** Stops every running call, as {@link Evaluator.stop} does. */
  readonly stopAll: Effect.Effect<void>
  /** An error no call's fiber saw, told in the output of the last call, on the console before the first. */
  readonly stray: (error: unknown) => void
  /** Epoch milliseconds: when a call last came or ended. */
  readonly lastActivity: () => number
  readonly running: () => number
}

const rejected = (session: string, errors: ReadonlyArray<RejectedError>): Answer => ({ _tag: "Rejected", session, printed: "", ...limitedErrors(errors) })

/** The line that imports `carried` where a call runs: a name of a call is read live from it. */
const importLine = ({ cell, name }: Carried): string => `import { ${name} } from "cell:${cell}"`

const served = (modules: ReadonlyArray<SessionModule>) => modules.map((module) => ({ module, text: surfaceText(module.surface) }))

export const make = Effect.fn("Session.evaluator")(function*(options: Options) {
  const { id: session, workspace } = options
  const cleanUp = Duration.fromInputUnsafe(options.cleanUp ?? CLEAN_UP)
  const known = served([general, ...options.modules])
  const functions = new Set(known.flatMap(({ text }) => text.members.map(({ name }) => name)))
  const packages = known.flatMap(({ module }) => module.packages ?? [])
  const texts = {
    imports: moduleTexts(packages),
    formats: (yield* Effect.forEach(options.modules, ({ formats }) => formats ?? Effect.succeed([]))).flat()
  }
  const checker = new Checker(workspace, packages, known)
  const calls = new Calls(Checker.offered(known.map(({ text }) => text)), workspace)
  const loads: ModuleLoads.Workspace = {
    root: workspace,
    packages,
    snapshotAt: (file, version) => checker.snapshotAt(file, version),
    standing: (specifier, containing) => checker.standing(specifier, containing)
  }
  yield* Effect.acquireRelease(Effect.sync(() => ModuleLoads.serve(loads)), (end) => Effect.sync(end))

  const valueShown = (value: unknown): string => shown(value, calls.frames)
  const all: Array<Served> = []
  const stops: Array<StopOf> = []
  const held = new Map<SessionModule, ReadonlyArray<string>>()
  const hostOf = (module: SessionModule): SessionHost => ({
    id: session,
    directory: options.directory,
    workspace,
    options: options.options ?? {},
    write: (text) => void calls.write(text),
    print: (line) => void calls.print(line),
    shown: valueShown,
    aside: Calls.aside,
    progress: (line) =>
      Effect.sync(() => {
        const call = calls.current()
        if (call !== undefined) call.progress = line
      }),
    leaves: (value) => Effect.sync(() => calls.leave(value)),
    holds: (lanes) =>
      Effect.suspend(() => {
        held.set(module, lanes)
        return options.holds([...new Set([...held.values()].flat())])
      }),
    stops: (stop) => void stops.push(stop),
    load: (file) =>
      Effect.tryPromise({
        try: () => {
          const snapshot = checker.standing(path.resolve(workspace, file), path.join(workspace, "code.ts"))
          if (snapshot === undefined) throw new Error("the workspace holds no such file")
          const errors = checker.errorsIn(snapshot)
          if (errors.length > 0) throw new Error(errors.join("\n"))
          return ModuleLoads.loaded(loads, file, snapshot)
        },
        catch: (error) => error instanceof Error ? error.message : String(error)
      }),
    calls: () => calls.info(),
    output: (id) => calls.output(id),
    wait: (id, seconds) => calls.wait(id, seconds),
    help: (about) => calls.tell(helpText(all, texts, about)),
    examples: (topics) => calls.tell(examplesText(all, topics))
  })
  for (const one of known) all.push({ ...one, functions: yield* one.module.make(hostOf(one.module)) })
  const prelude = yield* Effect.promise(() => Promise.all(PRELUDE.map(async (name) => [name, await ModuleLoads.loaded(loads, `effect/${name}`, undefined)] as const)))
  const offered: Readonly<Record<string, unknown>> = { ...Object.fromEntries(prelude), ...Object.assign({}, ...all.map(({ functions }) => functions)) }
  yield* captured((line) => calls.print(line), (text) => withAgentFrames(text, calls.frames))

  let lastActivity = yield* Clock.currentTimeMillis
  const fibers = yield* Scope.make("parallel")
  const stopAll = Effect.gen(function*() {
    for (const call of calls.running) call.stopped = true
    const closing = yield* Effect.forkDetach(Scope.close(fibers, Exit.void))
    yield* Fiber.await(closing).pipe(Effect.timeoutOption(cleanUp))
  })
  yield* Effect.addFinalizer(() => stopAll)

  const variablesOf = (specifier: string): unknown => {
    const cell = Number(specifier.slice("cell:".length))
    return cell === 0 ? offered : calls.get(`r${cell}`)!.variables
  }

  /** The code of `call`: its imports loaded, then its generator. */
  const body = (call: Call, snippet: Read, carried: ReadonlyArray<Carried>, checked: Checked) =>
    Effect.gen(function*() {
      const compiledCall = compiled(call.number, snippet, carried.map(importLine).join("\n"), checked.values)
      call.compiled = compiledCall
      const specifiers = snippet.imports.filter(({ names }) => names.length === 0 || names.some((name) => checked.values.includes(name)))
        .map(({ specifier }) => specifier)
      const modules = new Map(yield* Effect.promise(() =>
        Promise.all(specifiers.map(async (one) => [one, await ModuleLoads.loaded(loads, one, checked.files.get(one))] as const))
      ))
      const run = compiledCall.run(
        (specifier) => (specifier.startsWith("cell:") ? variablesOf(specifier) : modules.get(specifier)),
        (variables) => {
          call.variables = variables
        }
      )
      return yield* Effect.gen(run)
    })

  /** Starts `snippet` as the next call; the check and the start are one step, so two calls never take one number. */
  const start = (code: string, snippet: Read, now: number) => {
    const free = [...snippet.mentioned].filter((name) => !snippet.declared.has(name))
    const carried = calls.carried(free)
    const checked = checker.check(calls.next, snippet, carried, (name) => calls.setting(name)?.id)
    if ("errors" in checked) return checked
    const number = calls.next
    const call: Call = { number, id: `r${number}`, code, since: now, declared: snippet.declared, types: checked.types, printed: new BoundedText(), told: [], due: 0, awaits: new Set(), stopped: false, left: [], variables: {} }
    calls.add(call)
    return { call, effect: body(call, snippet, carried, checked) }
  }

  /** What `call` asked of `help` and `examples` and shows neither in what it printed nor in `value`. */
  const notShownBy = (call: Call, value: string) => {
    if (call.told.length === 0) return {}
    const printed = call.printed.toString()
    const notShown = [...new Set(call.told.filter(({ text }) => !printed.includes(text) && !value.includes(text)).map(({ asked }) => asked))]
    return notShown.length === 0 ? {} : { notShown }
  }

  /** The answer of `call` where `running` goes on: itself, or the one it waits for. */
  const goingOn = (call: Call, running: Call): Answer => {
    const { text: _, ...rest } = limited(call.printed, "", { call: call.id, session })
    const waits = running === call || call.ended !== undefined ? undefined : `${call.id} waits for it`
    const progress = [running.progress, waits].filter((one) => one !== undefined).join("; ")
    return { _tag: "Running", session, id: running.id, since: new Date(running.since).toISOString(), ...(progress === "" ? {} : { progress }), ...rest }
  }

  const answered = (call: Call): Answer => {
    const { ended } = call
    if (ended === undefined) return goingOn(call, calls.awaited(call))
    const from = { call: call.id, session }
    const { exit, names } = ended
    if (Exit.isSuccess(exit)) {
      const { value } = exit
      const waited = calls.goingOn(value)
      if (waited !== undefined && waited.ended === undefined) return goingOn(call, waited)
      if (value instanceof StartedJob) {
        const { text: _, ...rest } = limited(call.printed, "", from)
        return { _tag: "Job", session, id: value.id, kind: value.kind, page: value.page, ...rest, ...notShownBy(call, "") }
      }
      const whole = valueShown(value)
      const { text, ...rest } = limited(call.printed, whole, from)
      return { _tag: "Done", session, value: text, names, ...rest, ...notShownBy(call, whole) }
    }
    const error = failureOf(exit.cause, call, calls.frames)
    const { text, ...rest } = limited(call.printed, error.message, from)
    return { _tag: "Failed", session, error: { ...error, message: text }, names, ...rest, ...notShownBy(call, "") }
  }

  const evaluate = Effect.fn("Session.evaluate")(function*(code: string, wait: Duration.Input) {
    const now = yield* Clock.currentTimeMillis
    lastActivity = now
    const snippet = read(code, functions)
    if ("refusals" in snippet) {
      return rejected(session, snippet.refusals.map(({ at, message }) => ({ ...positionOf(code, at), message })))
    }
    const started = start(code, snippet, now)
    if ("errors" in started) return rejected(session, started.errors)
    const { call, effect } = started
    call.due = (yield* Clock.currentTimeMillis) + Duration.toMillis(wait)
    call.fiber = yield* Calls.as(call, Effect.scoped(effect)).pipe(
      Effect.onExit((exit) =>
        Effect.map(Clock.currentTimeMillis, (at) => {
          lastActivity = at
          calls.end(call, exit)
        })
      ),
      Effect.forkIn(fibers)
    )
    yield* Fiber.await(call.fiber).pipe(Effect.timeoutOption(wait))
    return answered(call)
  })

  /** What each module that holds `target` said of its stop, together; undefined where it is no module's. */
  const stoppedByModules = Effect.fn("Session.stoppedByModules")(function*(target: string, by: string | undefined) {
    const said = yield* Effect.forEach(stops, (stop) =>
      Effect.forkIn(stop(target, by), fibers).pipe(
        Effect.flatMap(Fiber.join),
        Effect.timeoutOption(cleanUp),
        Effect.map(Option.getOrElse(() => `${target} was told to stop and still ends after ${Duration.format(cleanUp)}`))
      ), { concurrency: "unbounded" })
    const answers = said.filter((one) => one !== undefined)
    return answers.length === 0 ? undefined : answers.join("; ")
  })

  const stop = Effect.fn("Session.stop")(function*(target: string, by?: string) {
    const call = calls.get(target)
    if (call?.fiber === undefined) {
      const said = yield* stoppedByModules(target, by)
      if (said !== undefined) return { session, target, said, names: [], sessionEnded: false }
      const running = calls.running.map(({ id }) => id)
      return yield* new NothingToStop({ target, next: running.length === 0 ? "No call runs." : `Running: ${running.join(", ")}.` })
    }
    const answer = (said: string): Stopped => ({ session, target, said, names: call.ended?.names ?? [], sessionEnded: false })
    if (call.ended !== undefined) return answer(`${target} had already ended`)
    call.stopped = true
    const interrupting = yield* Effect.forkIn(Fiber.interrupt(call.fiber), fibers)
    yield* Fiber.await(interrupting).pipe(Effect.timeoutOption(cleanUp))
    return answer(call.ended === undefined
      ? `${target} was told to stop and still cleans up after ${Duration.format(cleanUp)}; stop the session to end it`
      : `${target} is stopped${calls.leftBy(call) ? `: ${resultOf(target)}` : ""}`)
  })

  return {
    evaluate,
    stop,
    stopAll,
    stray: (error) => {
      const line = `[an error outside every call] ${valueShown(error)}`
      if (!calls.print(line)) console.error(line)
    },
    lastActivity: () => lastActivity,
    running: () => calls.running.length
  } satisfies Evaluator
})
