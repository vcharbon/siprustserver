import type * as Effect from "effect/Effect"

/** What the keeper offers. */
export interface Keeper {
  /** Keeps the lane `name` until it is stopped. */
  keep(name: string): Effect.Effect<void>
  /** Prints `line` as the code of no call. */
  mutter(line: string): Effect.Effect<void>
  /** The default export of the file at `file`, or why it does not load. */
  defaultOf(file: string): Effect.Effect<unknown>
}
