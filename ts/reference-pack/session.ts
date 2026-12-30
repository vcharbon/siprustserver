/**
 * The reference pack's session module (`pack.toml` `[modules] session`): one
 * shape beside those of the case form, the one its calls are made of
 * (`calls/caller-cancels.ts`), and one example that runs it.
 */
import type { SessionModule } from "@sip/session"
import * as Effect from "effect/Effect"
import { fileURLToPath } from "node:url"
import { callerCancels } from "./calls/caller-cancels.ts"
import type { Shapes } from "./session-surface.ts"

const RINGS_MS = 300

const shapes: Shapes = {
  callerCancels: (ringsMs = RINGS_MS) => callerCancels(ringsMs)
}

export const sessionModule: SessionModule = {
  name: "reference",
  summary: "a shape of the reference pack",
  surface: { file: fileURLToPath(new URL("./session-surface.ts", import.meta.url)), interface: "Shapes" },
  examples: [
    {
      topic: "shapes",
      title: "Cancel a call after two seconds of ringing",
      code: `
const cancelled = yield* run(callerCancels(2_000), { lane: "simulated" })
print(cancelled, cancelled.results[0]?.ladder())`
    }
  ],
  make: () => Effect.succeed({ ...shapes })
}
