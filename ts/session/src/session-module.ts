/**
 * The seam a session's functions come in through: a module gives named
 * functions, the TypeScript file that declares them, and examples. The checker
 * reads the declarations and `help` prints their doc comments, so a module
 * states each function once.
 *
 * A module file exports its {@link SessionModule} as `sessionModule`; the
 * process that serves the session imports it by path.
 */
import type * as Effect from "effect/Effect"
import type * as Scope from "effect/Scope"
import type { CallInfo, NoSuchCall, Waited } from "./general-surface.ts"
import type { ModuleText } from "./module-text.ts"

/** Where a module's functions are declared. */
export interface Surface {
  /** The TypeScript file, absolute; every type it exports can be named in a session. */
  readonly file: string
  /** The interface of that file whose members are the functions, each with its doc comment. */
  readonly interface: string
  /** The file, absolute, of types that the surface's file exports again and `help` prints as if they stood there. */
  readonly types?: string
}

export interface Example {
  readonly topic: string
  /** What the code does, in one line. */
  readonly title: string
  readonly code: string
}

/** What the code of a session, and the files it loads, import by name. */
export interface OfferedPackage {
  /** A package, offered whole, or `<package>/<path>`, that module alone. */
  readonly name: string
  /** A file, absolute, the package resolves from. */
  readonly from: string
}

/**
 * Stops `target` where it is the module's and says what it did; undefined
 * where it is not. `by` names who asks for what the session holds, where it is
 * not the session's own user.
 */
export type StopOf = (target: string, by: string | undefined) => Effect.Effect<string | undefined>

/** What a session gives the modules that serve it. */
export interface SessionHost {
  readonly id: string
  /** The session's own directory. */
  readonly directory: string
  /** The workspace's root: relative imports resolve from it. */
  readonly workspace: string
  /** What the session was opened with for its modules, by name. */
  readonly options: Readonly<Record<string, string>>
  /** Adds text to the output of the call that runs, as it is. */
  readonly write: (text: string) => void
  /** Adds a line to the output of the call that runs. */
  readonly print: (line: string) => void
  /** A value as text, as an answer shows it. */
  readonly shown: (value: unknown) => string
  /** Runs `effect` so that what it prints goes to the session's log and to no call's output. */
  readonly aside: <A, E, R>(effect: Effect.Effect<A, E, R>) => Effect.Effect<A, E, R>
  /** States how far the call that runs has come, in place of what it stated before. */
  readonly progress: (line: string) => Effect.Effect<void>
  /** Keeps `value`, the result so far of a function that a stop cuts short, for whoever waits for the call; where no stop asked for the end of that call, it is dropped. */
  readonly leaves: (value: unknown) => Effect.Effect<void>
  /** States the lanes the module holds for the session, in place of those it stated before. */
  readonly holds: (lanes: ReadonlyArray<string>) => Effect.Effect<void>
  /** Has `stop` asked of each target that is no call of the session, `lane:<name>` for one, as every module's is: each stops its own part. */
  readonly stops: (stop: StopOf) => void
  /** What the file at `file`, a path from the workspace's root, exports as it stands now; fails with why it does not load, a type that does not hold in it or in what it imports included. */
  readonly load: (file: string) => Effect.Effect<Readonly<Record<string, unknown>>, string>
  readonly calls: () => ReadonlyArray<CallInfo>
  readonly output: (id: string) => string
  /** Waits for a call: `seconds`, or as long as the call that asks has until its answer. */
  readonly wait: (id: string, seconds: number | undefined) => Effect.Effect<Waited, NoSuchCall>
  readonly help: (about: ReadonlyArray<unknown>) => string
  readonly examples: (topics: ReadonlyArray<string>) => string
}

/**
 * What a session is offered. A process that a function starts ends with the
 * session, unless it leads a process group of its own: a function that starts
 * something meant to outlive the session, a job, starts it detached.
 */
export interface SessionModule {
  readonly name: string
  /** What the module is for, in one line. */
  readonly summary: string
  readonly surface: Surface
  readonly examples: ReadonlyArray<Example>
  /** What it offers to import; `help` prints what a module offered alone declares. */
  readonly packages?: ReadonlyArray<OfferedPackage>
  /** The files its workspace may hold, by the names `help` takes: what each is for, and the keys it may state. Read once, as the session opens. */
  readonly formats?: Effect.Effect<ReadonlyArray<ModuleText>>
  /** The functions, by the names the surface declares; what they acquire is released when the session closes. */
  readonly make: (host: SessionHost) => Effect.Effect<Readonly<Record<string, unknown>>, never, Scope.Scope>
}

/** The value of a call that started a job: the call answers `Job` and not `Done`. */
export class StartedJob {
  constructor(
    readonly id: number,
    readonly kind: "campaign" | "fuzz",
    readonly page: string
  ) {}
}
