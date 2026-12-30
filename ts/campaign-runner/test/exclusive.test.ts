/**
 * Two runs that provision one environment, against a real postgres: the second
 * waits for the first, saying for whom, and goes on once it gave the
 * environment back; one that does not wait is refused by name; two
 * environments never meet. A wait that is interrupted holds nothing.
 */
import { layerFromUrl } from "@sip/store/client"
import { served, urlFor } from "@sip/store/test-server"
import * as Deferred from "effect/Deferred"
import * as Effect from "effect/Effect"
import * as Fiber from "effect/Fiber"
import type { SqlClient } from "effect/unstable/sql/SqlClient"
import { describe, expect, it } from "vitest"
import { exclusively, RunHeld } from "../src/exclusive.js"

const PACK = { lock: `exclusive-test-${process.pid}`, verb: "test run" }
const NOW = { patience: { waitMs: 0 } }

/** Each `effect` on a client of its own, as two processes hold two. */
const run = <A, E>(effect: Effect.Effect<A, E, SqlClient>) => Effect.runPromise(effect.pipe(Effect.provide(layerFromUrl(urlFor("postgres")))))

const HOLDER = `the environment one, held by test run, pid ${process.pid}`

describe.skipIf(!served)("an environment's lock", () => {
  it("is waited for by the second run, which says for whom, and taken once the first gave it back", async () => {
    const said: Array<string | undefined> = []
    const events: Array<string> = []
    await run(Effect.gen(function*() {
      const waits = yield* Deferred.make<void>()
      const held = yield* Deferred.make<void>()
      const first = yield* Effect.forkChild(Effect.scoped(Effect.gen(function*() {
        yield* exclusively(PACK, "one", NOW)
        yield* Deferred.succeed(held, undefined)
        yield* Deferred.await(waits)
        events.push("first done")
      })))
      yield* Deferred.await(held)
      yield* Effect.scoped(Effect.andThen(
        exclusively(PACK, "one", {
          patience: { waitMs: 60_000 },
          watch: (who) => {
            said.push(who)
            return Effect.asVoid(Deferred.succeed(waits, undefined))
          }
        }),
        Effect.sync(() => events.push("second in"))
      ))
      yield* Fiber.join(first)
    }))
    expect(events).toEqual(["first done", "second in"])
    expect(said).toEqual([HOLDER, undefined])
  })

  it("refuses by name a run that does not wait, and is no matter to another environment", async () => {
    const { refused, other } = await run(Effect.scoped(Effect.gen(function*() {
      yield* exclusively(PACK, "one", NOW)
      const refused = yield* Effect.flip(Effect.scoped(exclusively(PACK, "one", NOW)))
      const other = yield* Effect.result(Effect.scoped(exclusively(PACK, "two", NOW)))
      return { refused, other }
    })))
    expect(refused).toBeInstanceOf(RunHeld)
    expect((refused as RunHeld).message).toBe(`${HOLDER}: stop it, or run again once it ended`)
    expect(other._tag).toBe("Success")
  })

  it("is held by no run whose wait was interrupted", async () => {
    const after = await run(Effect.gen(function*() {
      yield* Effect.scoped(Effect.gen(function*() {
        yield* exclusively(PACK, "one", NOW)
        const waits = yield* Deferred.make<void>()
        const second = yield* Effect.forkChild(Effect.scoped(
          exclusively(PACK, "one", { patience: { waitMs: 60_000 }, watch: () => Effect.asVoid(Deferred.succeed(waits, undefined)) })
        ))
        yield* Deferred.await(waits)
        yield* Fiber.interrupt(second)
      }))
      return yield* Effect.result(Effect.scoped(exclusively(PACK, "one", NOW)))
    }))
    expect(after._tag).toBe("Success")
  })
})
