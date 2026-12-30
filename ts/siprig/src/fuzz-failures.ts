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
          : Effect.map(this.#provided(judgedIn(dir, "call-id")), (judged) => new Replay(judged, failuresOf(judged, dir, this.#reader, this.#provided)))
      })
    )
  }

  minimise(options?: { readonly times?: number }): Effect.Effect<FuzzCause, FuzzError> {
    return this.#reader.placed(["minimise", this.#dir, this.seed, "--sig", this.#signature, ...timesOf(options)]).pipe(
      Effect.flatMap(saidBy),
      Effect.map((said) => new Cause(NEEDS.exec(said)?.[1] ?? "", said))
    )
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

  constructor({ failed, placed }: FuzzRun.Judged, readonly failures: ReadonlyArray<Failure>) {
    this.calls = placed
    this.failed = failed
  }

  [inspect.custom](): string {
    return [`failed ${this.failed} of ${this.calls}`, ...this.failures.map(({ short }) => `  ${short}`)].join("\n")
  }
}

class Cause implements FuzzCause {
  constructor(readonly needs: string, readonly steps: string) {}

  [inspect.custom](): string {
    return this.steps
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
