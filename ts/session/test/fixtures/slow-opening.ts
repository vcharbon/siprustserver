/** A session module of the tests that holds the opening of its session until the file of the option `opens` stands. */
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import { fileURLToPath } from "node:url"
import type { SessionModule } from "../../src/session-module.ts"

export interface Slow {
  /** Says that the session opened. */
  opened(): boolean
}

export const sessionModule: SessionModule = {
  name: "slow",
  summary: "an opening the test holds",
  surface: { file: fileURLToPath(import.meta.url), interface: "Slow" },
  examples: [],
  make: (host) =>
    Effect.gen(function*() {
      while (!fs.existsSync(host.options["opens"]!)) yield* Effect.sleep("20 millis")
      const functions: Slow = { opened: () => true }
      return { ...functions }
    })
}
