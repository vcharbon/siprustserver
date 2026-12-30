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

/** Where a module's functions are declared. */
export interface Surface {
  /** The TypeScript file, absolute; every type it exports can be named in a session. */
  readonly file: string
  /** The interface of that file whose members are the functions, each with its doc comment. */
  readonly interface: string
}

export interface Example {
  readonly topic: string
  /** What the code does, in one line. */
  readonly title: string
  readonly code: string
}

/** A package the code of a session, and the files it loads, import by name. */
export interface OfferedPackage {
  readonly name: string
  /** A file, absolute, the package resolves from. */
  readonly from: string
}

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
  /** States how far the call that runs has come, in place of what it stated before. */
  readonly progress: (line: string) => Effect.Effect<void>
  /** States the lanes the session holds, in place of those it stated before. */
  readonly holds: (lanes: ReadonlyArray<string>) => Effect.Effect<void>
  readonly calls: () => ReadonlyArray<CallInfo>
  readonly output: (id: string) => string
  readonly wait: (id: string, seconds: number) => Effect.Effect<Waited, NoSuchCall>
  readonly help: (about: unknown) => string
  readonly examples: (topic: string | undefined) => string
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
  readonly packages?: ReadonlyArray<OfferedPackage>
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
