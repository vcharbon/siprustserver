/** The functions of the tests' own module. */
import type * as Effect from "effect/Effect"

/** A job as it starts. */
export interface Job {
  readonly page: string
}

export interface Gates {
  /** Waits until the gate opens. Many can wait. */
  pass(gate: string): Effect.Effect<void>
  /** Opens a gate: the calls that wait at it go on. */
  open(gate: string): Effect.Effect<void>
  /** An option the session was opened with. */
  option(name: string): string | undefined
  jobs: {
    /** Starts a job. It answers its page. */
    start(): Effect.Effect<Job>
  }
  /** Waits until the gate opens. A stop meanwhile leaves the gate's name as its result. */
  hold(gate: string): Effect.Effect<void>
}
