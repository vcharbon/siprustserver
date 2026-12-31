/** The functions every session offers, as its code sees them. */
import type * as Effect from "effect/Effect"
import type { NoSuchCall } from "./no-such-call.ts"

export type { NoSuchCall } from "./no-such-call.ts"

/** One call of the session. */
export interface CallInfo {
  readonly id: string
  readonly state: "running" | "done" | "failed" | "stopped"
  /** When it began, ISO 8601. */
  readonly since: string
  /** The first line of its code. */
  readonly code: string
  /** The variables it set; empty while it runs. */
  readonly names: ReadonlyArray<string>
  /** How far it has come, where a function states it. */
  readonly progress?: string
}

/** How a call that ended failed. */
export interface CallError {
  readonly tag: string
  readonly message: string
  /** Whether the code broke (a thrown exception), rather than failed with an error of its type. */
  readonly defect: boolean
  /** What to do about an expected error. */
  readonly next?: string
}

/** A call waited for: how it ended with the values it set, or that it still runs. */
export type Waited =
  | { readonly _tag: "Done"; readonly id: string; readonly value: unknown; readonly names: Readonly<Record<string, unknown>> }
  | { readonly _tag: "Stopped"; readonly id: string; readonly value: unknown; readonly names: Readonly<Record<string, unknown>> }
  | { readonly _tag: "Failed"; readonly id: string; readonly error: CallError; readonly names: Readonly<Record<string, unknown>> }
  | { readonly _tag: "Running"; readonly id: string; readonly since: string; readonly progress?: string }

/** How a shell command ended. */
export interface BashResult {
  /** Its exit code; 128 and the signal's number where a signal ended it. */
  readonly code: number
  /** What it wrote, both outputs in the order they came, whole up to 2,000,000 characters: of a longer one the first and the last million. */
  readonly output: string
}

export interface General {
  /** What the session offers and how its code is written; for each function named, its declaration. Takes functions or their names. */
  help(...about: ReadonlyArray<unknown>): string
  /** Code to start from: the topics, or the examples of each one named. */
  examples(...topics: ReadonlyArray<string>): string
  /** The calls of this session, the ended ones included. */
  calls(): ReadonlyArray<CallInfo>
  /** What a call has printed so far, whole up to 2,000,000 characters: of a longer one the first and the last million. Print a slice of it when it is long. */
  output(id: string): string
  /** Waits for a call that still runs: these seconds, or as long as this call has until its own answer. Gives its value and every variable it set, also those a later call has declared again; `Running` where it goes on. `Stopped` where a stop cut short a function that has a result so far: `value` is that result, a list of them where the stop cut several. A stopped call that has none is `Failed`. */
  wait(id: string, seconds?: number | { readonly seconds?: number }): Effect.Effect<Waited, NoSuchCall>
  /** Runs a shell command in the workspace's root and prints what it writes as it comes. A stop ends it; what it leaves running ends with the session. */
  bash(command: string): Effect.Effect<BashResult>
  /** Shows values in the answer. A string is printed as it is. `console.log` and `Effect.log` do the same. */
  print(...values: ReadonlyArray<unknown>): void
}
