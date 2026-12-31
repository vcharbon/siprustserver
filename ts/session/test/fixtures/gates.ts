/** A session module of the tests: gates a call waits at, held open or shut by another call or by the test. */
import * as Effect from "effect/Effect"
import * as Latch from "effect/Latch"
import { fileURLToPath } from "node:url"
import { type SessionModule, StartedJob } from "../../src/session-module.ts"
import type { Gates } from "./gate-surface.ts"

export const sessionModule: SessionModule = {
  name: "gates",
  summary: "gates to wait at",
  surface: { file: fileURLToPath(new URL("./gate-surface.ts", import.meta.url)), interface: "Gates" },
  examples: [{ topic: "gates", title: "Wait at a gate", code: "yield* pass(\"a\")" }],
  make: (host) =>
    Effect.sync(() => {
      const gates = new Map<string, Latch.Latch>()
      const gate = (name: string) => {
        const latch = gates.get(name) ?? Latch.makeUnsafe()
        gates.set(name, latch)
        return latch
      }
      const functions: Gates = {
        pass: (name) => Effect.andThen(host.progress(`at gate ${name}`), gate(name).await),
        hold: (name) =>
          Effect.andThen(host.progress(`at gate ${name}`), gate(name).await).pipe(
            Effect.onInterrupt(() => Effect.andThen(Effect.yieldNow, host.leaves(name)))
          ),
        open: (name) => gate(name).open,
        option: (name) => host.options[name],
        jobs: { start: () => Effect.succeed(new StartedJob(12, "campaign", "/jobs/12")) }
      }
      return { ...functions }
    })
}
