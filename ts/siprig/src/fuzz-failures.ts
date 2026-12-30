/** The ways the calls of a fuzz run failed, as a session's code reads them: each one's call drawn, placed again, or reduced to what it needs to fail. */
import * as Effect from "effect/Effect"
import type * as FileSystem from "effect/FileSystem"
import { inspect } from "node:util"
import type { FuzzGenerator } from "./fuzz-generator.ts"
import { FuzzRun } from "./fuzz-run.ts"
import { JobUnread } from "./job-errors.ts"
import type { FuzzCause, FuzzError, FuzzFailure, FuzzReplay } from "./job-surface.ts"

/** The reader of the runs (`callfuzz-out`), as a failure needs it. */
export interface Reader {
  readonly read: (args: ReadonlyArray<string>) => Effect.Effect<FuzzGenerator.Ended, JobUnread>
  /** The same, for what places calls: with the lane held. */
  readonly placed: (args: ReadonlyArray<string>) => Effect.Effect<FuzzGenerator.Ended, FuzzError>
}

type Files = FileSystem.FileSystem

const NEXT = "Start the job again, or read its log with `log()`."

const saidBy = ({ code, said }: FuzzGenerator.Ended): Effect.Effect<string, JobUnread> =>
  code === 0 ? Effect.succeed(said.trimEnd()) : Effect.fail(new JobUnread({ detail: said.trim(), next: NEXT }))

const timesOf = (options: { readonly times?: number } | undefined): ReadonlyArray<string> => options?.times === undefined ? [] : ["--times", String(options.times)]

/** The directory a replay says it judged. */
const JUDGED = /^read (.+)\/TRIAGE\.md$/m
const NEEDS = /^needs: (.*)$/m

/** What `callfuzz-out minimise` names where the plainest call that is answered fails, and the shape word a basic case holds beside it. */
const BASIC = /^(?:nothing it drew: the plainest call fails so|end=callee-bye)$/

/**
 * The words of a draw that no case holds: a network that loses, repeats or
 * holds back a message, a message sent beside the call or at a port of
 * nobody's, a head laid out as no step states it, a callee held, what a party
 * says.
 */
const BEYOND_CASES = new RegExp(
  "(?:^|, )(?:" + [
    "[a-z]+-rate=",
    "(?:lost-message|copy|stray|reattempt|head|name|held|train)\\b",
    "nat\\(",
    "decor\\((?:alice|bob)\\)(?!:X-)",
    "(?:(?:alice|bob):)?(?:source|leap|silence|marker|digits|loss|outage|late|twice|stranger|early-talk|move|refer)\\b"
  ].join("|") + ")"
)

/** The form of a case that holds a call of which `needs` is left. */
const formOf = (needs: string): NonNullable<FuzzCause["form"]> => (BASIC.test(needs) ? "defineBasicCase" : BEYOND_CASES.test(needs) ? "none" : "CallFlow")

/** What follows the line of the needs where a word is left: it may be no cause. */
const NO_CAUSE = "These words are not yet a cause: they may only make the call longer, or add messages. Before you name one, try a plain call as long, and one with as many messages."

/** `said` with {@link NO_CAUSE} under its needs, but where the plainest call fails too. */
const warned = (said: string): string => said.replace(NEEDS, (line, needs: string) => (needs.startsWith("nothing it drew: the plainest") ? line : `${line}\n${NO_CAUSE}`))

const KEEPS: Readonly<Record<NonNullable<FuzzCause["form"]>, string>> = {
  defineBasicCase: "`defineBasicCase` holds it: `examples(\"fuzz\")` writes one.",
  CallFlow: "`CallFlow` holds it: `examples(\"flow\")` writes one.",
  none: "No case holds it: a case has a network that loses nothing, lays a message out one way and says no audio of its own. Keep its seed and the last command above."
}

class Failure implements FuzzFailure {
  readonly count: number
  readonly seed: string
  readonly line: string
  readonly draw: string
  readonly #signature: string
  readonly #dir: string
  readonly #reader: Reader
  readonly #provided: <A, E>(effect: Effect.Effect<A, E, Files>) => Effect.Effect<A, E>

  constructor({ count, draw, line, seed, signature }: FuzzRun.Signature, dir: string, reader: Reader, provided: <A, E>(effect: Effect.Effect<A, E, Files>) => Effect.Effect<A, E>) {
    this.count = count
    this.seed = seed
    this.line = line
    this.draw = draw
    this.#signature = signature
    this.#dir = dir
    this.#reader = reader
    this.#provided = provided
  }

  ladder(): Effect.Effect<string, JobUnread> {
    return Effect.flatMap(this.#reader.read(["ladder", this.#dir, this.seed]), saidBy)
  }

  replay(options?: { readonly times?: number }): Effect.Effect<FuzzReplay, FuzzError> {
    return this.#reader.placed(["replay", this.#dir, this.seed, ...timesOf(options)]).pipe(
      Effect.flatMap(saidBy),
      Effect.flatMap((said) => {
        const dir = JUDGED.exec(said)?.[1]
        return dir === undefined
          ? Effect.fail(new JobUnread({ detail: said, next: NEXT }))
          : Effect.map(this.#provided(judgedIn(dir, "call-id")), (judged) => new Replay(judged, this.#signature, failuresOf(judged, dir, this.#reader, this.#provided)))
      })
    )
  }

  minimise(options?: { readonly times?: number }): Effect.Effect<FuzzCause, FuzzError> {
    return this.#reader.placed(["minimise", this.#dir, this.seed, "--sig", this.#signature, ...timesOf(options)]).pipe(
      Effect.flatMap(saidBy),
      Effect.map((said) => new Cause(NEEDS.exec(said)?.[1], said))
    )
  }

  /** Whether its calls failed as `signature` tells. */
  isOf(signature: string): boolean {
    return this.#signature === signature
  }

  /** On one line. */
  get short(): string {
    return `${this.count} call${this.count === 1 ? "" : "s"}, first seed ${this.seed}: ${this.line}`
  }

  [inspect.custom](): string {
    return `${this.short}\n  draw: ${this.draw}\n  \`ladder()\` draws the call, \`replay()\` places it again, \`minimise()\` finds what it needs to fail`
  }
}

class Replay implements FuzzReplay {
  readonly calls: number
  readonly failed: number
  readonly others: ReadonlyArray<Failure>

  constructor({ placed }: FuzzRun.Judged, signature: string, failures: ReadonlyArray<Failure>) {
    this.calls = placed
    this.failed = failures.find((one) => one.isOf(signature))?.count ?? 0
    this.others = failures.filter((one) => !one.isOf(signature))
  }

  [inspect.custom](): string {
    return [`${this.failed} of ${this.calls} failed as it did`, ...this.others.map(({ short }) => `  another way: ${short}`)].join("\n")
  }
}

class Cause implements FuzzCause {
  declare readonly needs?: string
  declare readonly form?: NonNullable<FuzzCause["form"]>

  readonly steps: string

  constructor(needs: string | undefined, said: string) {
    this.steps = warned(said)
    if (needs === undefined) return
    this.needs = needs
    this.form = formOf(needs)
  }

  [inspect.custom](): string {
    return this.form === undefined ? this.steps : `${this.steps}\n${KEEPS[this.form]}`
  }
}

/** The run in `dir` as judged (`fuzz-run.ts` `judged`), or that it is not. */
export const judgedIn = (dir: string, by?: "seed" | "call-id") =>
  FuzzRun.judged(dir, by).pipe(Effect.mapError((why) => new JobUnread({ detail: `the calls are not judged: ${why.message}`, next: NEXT })))

/** The failures of the run in `dir`, `judged`, their calls read and placed by `reader`. */
export const failuresOf = (
  { signatures }: FuzzRun.Judged,
  dir: string,
  reader: Reader,
  provided: <A, E>(effect: Effect.Effect<A, E, Files>) => Effect.Effect<A, E>
): ReadonlyArray<Failure> => signatures.map((signature) => new Failure(signature, dir, reader, provided))

export * as FuzzFailures from "./fuzz-failures.ts"
