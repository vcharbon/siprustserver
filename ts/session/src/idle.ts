/** The end of a session nobody uses. */
import * as Clock from "effect/Clock"
import * as Duration from "effect/Duration"
import * as Effect from "effect/Effect"
import type { Evaluator } from "./evaluator.ts"

/** Ends once `idle` has passed since the last call came or ended, with no call running; answers why the session closes. */
export const untilIdle = Effect.fn("Session.untilIdle")(function*(
  evaluator: Pick<Evaluator, "lastActivity" | "running">,
  idle: Duration.Duration
) {
  for (;;) {
    const left = evaluator.lastActivity() + Duration.toMillis(idle) - (yield* Clock.currentTimeMillis)
    if (evaluator.running() === 0 && left <= 0) return `no call for ${Duration.format(idle)}`
    yield* Effect.sleep(left > 0 ? left : idle)
  }
})
