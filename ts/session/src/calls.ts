/** The calls of a session: what each printed, set and ended on. */
import * as Cause from "effect/Cause"
import * as Context from "effect/Context"
import * as Effect from "effect/Effect"
import * as Exit from "effect/Exit"
import * as Fiber from "effect/Fiber"
import { BoundedText } from "./bounded-text.ts"
import type { Carried } from "./checker.ts"
import type { Compiled, Variables } from "./compiled.ts"
import { failureOf } from "./failure.ts"
import type { Frames } from "./frames.ts"
import type { CallInfo, Waited } from "./general-surface.ts"
import { NoSuchCall } from "./no-such-call.ts"

export interface Call {
  readonly number: number
  readonly id: string
  readonly code: string
  /** Epoch milliseconds. */
  readonly since: number
  /** The names it declares, each `true` where a later call may assign it. */
  readonly declared: ReadonlyMap<string, boolean>
  readonly types: ReadonlyArray<string>
  readonly printed: BoundedText
  progress?: string
  /** Whether a stop asked for its end. */
  stopped: boolean
  variables: Variables
  compiled?: Compiled
  fiber?: Fiber.Fiber<unknown, unknown>
  /** How it ended, and the variables it had set by then. */
  ended?: { readonly exit: Exit.Exit<unknown, unknown>; readonly names: ReadonlyArray<string> }
}

/** The call whose code a fiber runs, inherited by the fibers it forks. */
const Current = Context.Reference<Call | undefined>("@sip/session/CurrentCall", { defaultValue: () => undefined })

const isSet = (variables: Variables, name: string): boolean => {
  try {
    void variables[name]
    return true
  } catch {
    return false
  }
}

const sinceOf = (call: Call): string => new Date(call.since).toISOString()

const progressOf = (call: Call) => (call.progress === undefined ? {} : { progress: call.progress })

export class Calls {
  readonly #all: Array<Call> = []
  /** The call each name is read from. */
  readonly #owners = new Map<string, Carried>()

  constructor(offered: ReadonlyArray<string>, readonly workspace: string) {
    for (const name of offered) this.#owners.set(name, { name, cell: 0, assignable: false })
  }

  get frames(): Frames {
    return { workspace: this.workspace, placeOf: (call, line, column) => this.#all[call - 1]?.compiled?.placeOf(line, column) }
  }

  get next(): number {
    return this.#all.length + 1
  }

  get last(): Call | undefined {
    return this.#all.at(-1)
  }

  get running(): ReadonlyArray<Call> {
    return this.#all.filter((call) => call.ended === undefined)
  }

  add(call: Call): void {
    this.#all.push(call)
  }

  get(id: string): Call | undefined {
    return this.#all.find((call) => call.id === id)
  }

  known(id: string): Effect.Effect<Call, NoSuchCall> {
    return Effect.suspend(() => {
      const call = this.get(id)
      return call === undefined ? Effect.fail(this.#unknown(id)) : Effect.succeed(call)
    })
  }

  /** The call still running that is to set `name` after every call that has set it. */
  setting(name: string): Call | undefined {
    const after = this.#owners.get(name)?.cell ?? 0
    return this.running.findLast((call) => call.number > after && call.declared.has(name))
  }

  /** Where each of `names` is read from; none for a name that a running call is to set. */
  carried(names: Iterable<string>): ReadonlyArray<Carried> {
    return [...names].flatMap((name) => {
      const owner = this.#owners.get(name)
      return owner === undefined || this.setting(name) !== undefined ? [] : [owner]
    })
  }

  /** Records the end of `call`: each variable it had set is read from it, unless a later call has declared the name. */
  end(call: Call, exit: Exit.Exit<unknown, unknown>): void {
    const names = Object.keys(call.variables).filter((name) => isSet(call.variables, name))
    call.ended = { exit, names }
    for (const name of [...names, ...call.types]) {
      if ((this.#owners.get(name)?.cell ?? 0) > call.number) continue
      this.#owners.set(name, { name, cell: call.number, assignable: call.declared.get(name) === true })
    }
  }

  /** The call whose code runs now; the last one for a callback no fiber runs, none for a fiber that is no call's. */
  current(): Call | undefined {
    const fiber = Fiber.getCurrent()
    return fiber === undefined ? this.last : fiber.getRef(Current)
  }

  /** Adds `text` to the output of the current call; false where there is none. */
  write(text: string): boolean {
    const call = this.current()
    if (call === undefined) return false
    call.printed.add(text)
    return true
  }

  /** Adds a line to the output of the current call; false where there is none. */
  print(line: string): boolean {
    return this.write(`${line}\n`)
  }

  /** `effect` run as the code of `call`. */
  static as<A, E, R>(call: Call, effect: Effect.Effect<A, E, R>): Effect.Effect<A, E, R> {
    return Effect.provideService(effect, Current, call)
  }

  /** `effect` run as the code of no call. */
  static aside<A, E, R>(effect: Effect.Effect<A, E, R>): Effect.Effect<A, E, R> {
    return Effect.provideService(effect, Current, undefined)
  }

  info(): ReadonlyArray<CallInfo> {
    return this.#all.map((call) => ({
      id: call.id,
      state: this.#stateOf(call),
      since: sinceOf(call),
      code: call.code.trim().split("\n")[0]!,
      names: call.ended?.names ?? [],
      ...progressOf(call)
    }))
  }

  output(id: string): string {
    const call = this.get(id)
    if (call === undefined) throw this.#unknown(id)
    return call.printed.toString()
  }

  wait(id: string, seconds: number): Effect.Effect<Waited, NoSuchCall> {
    return this.known(id).pipe(
      Effect.tap((call) => (call.fiber === undefined ? Effect.void : Fiber.await(call.fiber).pipe(Effect.timeoutOption(seconds * 1000)))),
      Effect.map((call) => this.#waited(call))
    )
  }

  #unknown(id: string): NoSuchCall {
    return new NoSuchCall({ id, next: this.#all.length === 0 ? "It has none yet." : `It has r1 to r${this.#all.length}: \`calls()\` lists them.` })
  }

  #stateOf({ ended, stopped }: Call): CallInfo["state"] {
    if (ended === undefined) return "running"
    if (Exit.isSuccess(ended.exit)) return "done"
    return stopped && Cause.hasInterruptsOnly(ended.exit.cause) ? "stopped" : "failed"
  }

  #waited(call: Call): Waited {
    const { ended, id } = call
    if (ended === undefined) return { _tag: "Running", id, since: sinceOf(call), ...progressOf(call) }
    const names = Object.fromEntries(ended.names.map((name) => [name, call.variables[name]]))
    return Exit.isSuccess(ended.exit)
      ? { _tag: "Done", id, value: ended.exit.value, names }
      : { _tag: "Failed", id, error: failureOf(ended.exit.cause, call, this.frames), names }
  }
}
