/** A session module of the tests: it keeps lanes, which a stop takes from it. */
import * as Console from "effect/Console"
import * as Effect from "effect/Effect"
import { fileURLToPath } from "node:url"
import type { SessionModule } from "../../src/session-module.ts"
import type { Keeper } from "./keeper-surface.ts"

export const sessionModule: SessionModule = {
  name: "keeper",
  summary: "lanes to keep",
  surface: { file: fileURLToPath(new URL("./keeper-surface.ts", import.meta.url)), interface: "Keeper" },
  examples: [],
  make: (host) =>
    Effect.sync(() => {
      const kept = new Set<string>()
      const told = Effect.suspend(() => host.holds([...kept]))
      host.stops((target, by) => {
        const lane = target.replace(/^lane:/, "")
        if (!kept.delete(lane)) return Effect.succeed(undefined)
        return Effect.as(told, `${lane} is given to ${by ?? "nobody"}`)
      })
      const functions: Keeper = {
        keep: (name) => Effect.suspend(() => Effect.andThen(Effect.sync(() => kept.add(name)), told)),
        mutter: (line) => host.aside(Console.log(line)),
        defaultOf: (file) => Effect.match(host.load(file), { onFailure: (why) => why, onSuccess: (exported) => exported["default"] })
      }
      return { ...functions }
    })
}
