/** The calls of a session: what each printed, set and ended on. */
import * as Cause from "effect/Cause"
import * as Clock from "effect/Clock"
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
import type { Told } from "./help.ts"
import { NoSuchCall } from "./no-such-call.ts"

/** How long before a call's own answer is due a wait without a bound ends, in ms: that answer then holds what the wait gave. */
const BEFORE_DUE = 1_000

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
  /** What it asked of `help` and `examples`. */
  readonly told: Array<Told>
  /** Epoch milliseconds: when its answer is due, whether or not it ended. */
  due: number
  /** The calls its code waits for now. */
  readonly awaits: Set<Call>
  /** Whether a stop asked for its end. */
  stopped: boolean
  /** The results so far of the functions that the stop cut short. */
  readonly left: Array<unknown>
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
  /** What a wait gave of a call that went on, with that call. */
  readonly #goingOn = new WeakMap<object, Call>()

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

  /** Keeps `value` as what the current call leaves, where a stop asked for its end. */
  leave(value: unknown): void {
    const call = this.current()
    if (call?.stopped === true) call.left.push(value)
  }

  /** Whether `call` was stopped and a wait for it gives a result. */
  leftBy(call: Call): boolean {
    return this.#stateOf(call) === "stopped" && call.left.length > 0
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

  /** Adds a text of `help` or `examples` to what the current call asked for. */
  tell(told: Told): string {
    this.current()?.told.push(told)
    return told.text
  }

  /** The call `id` once it ended, or as it goes on after `seconds`: without them, shortly before the answer of the call that waits is due, and with no bound where that one was answered already. A call that names itself is not waited for. */
  wait(id: string, seconds: number | undefined): Effect.Effect<Waited, NoSuchCall> {
    return Effect.gen({ self: this }, function*() {
      const call = yield* this.known(id)
      const { fiber } = call
      const waiting = this.current()
      if (fiber === undefined || call === waiting) return this.#waited(call)
      const left = (waiting?.due ?? 0) - (yield* Clock.currentTimeMillis)
      const bound = seconds !== undefined ? seconds * 1000 : left > 0 ? Math.max(0, left - BEFORE_DUE) : undefined
      const end: Effect.Effect<unknown> = bound === undefined ? Fiber.await(fiber) : Effect.timeoutOption(Fiber.await(fiber), bound)
      waiting?.awaits.add(call)
      yield* Effect.ensuring(end, Effect.sync(() => waiting?.awaits.delete(call)))
      return this.#waited(call)
    })
  }

  /** The call that `value` tells of, where `value` is what a wait gave of one that went on. */
  goingOn(value: unknown): Call | undefined {
    return typeof value === "object" && value !== null ? this.#goingOn.get(value) : undefined
  }

  /** The running call at the end of `call`'s wait: `call` itself where it waits for none, or for several. */
  awaited(call: Call): Call {
    const seen = new Set<Call>()
    let last = call
    while (!seen.has(last)) {
      seen.add(last)
      const [next, ...others] = last.awaits
      if (next !== undefined && others.length === 0 && next.ended === undefined) last = next
    }
    return last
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
    if (ended === undefined) {
      const going = { _tag: "Running", id, since: sinceOf(call), ...progressOf(call) } as const
      this.#goingOn.set(going, call)
      return going
    }
    const names = Object.fromEntries(ended.names.map((name) => [name, call.variables[name]]))
    if (this.leftBy(call)) return { _tag: "Stopped", id, value: call.left.length === 1 ? call.left[0] : call.left, names }
    return Exit.isSuccess(ended.exit)
      ? { _tag: "Done", id, value: ended.exit.value, names }
      : { _tag: "Failed", id, error: failureOf(ended.exit.cause, call, this.frames), names }
  }
}
