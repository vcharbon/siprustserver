/** When a session nobody uses closes, on the test clock. */
import * as Duration from "effect/Duration"
import * as Effect from "effect/Effect"
import * as Fiber from "effect/Fiber"
import { TestClock } from "effect/testing"
import { expect, it } from "vitest"
import { untilIdle } from "../src/idle.ts"

it("closes after the idle time without a call, counted from the end of the last one, and never while one runs", () =>
  Effect.gen(function*() {
    let lastActivity = 0
    let running = 0
    const closing = yield* Effect.forkChild(untilIdle({ lastActivity: () => lastActivity, running: () => running }, Duration.hours(8)))
    yield* Effect.yieldNow
    yield* TestClock.adjust("7 hours")
    lastActivity = 7 * 3_600_000
    running = 1
    yield* TestClock.adjust("20 hours")
    expect(closing.pollUnsafe()).toBeUndefined()
    lastActivity = 27 * 3_600_000
    running = 0
    yield* TestClock.adjust("7 hours")
    expect(closing.pollUnsafe()).toBeUndefined()
    yield* TestClock.adjust("1 hour")
    expect(yield* Fiber.join(closing)).toContain("no call for 8h")
  }).pipe(Effect.provide(TestClock.layer()), Effect.scoped, Effect.runPromise))
