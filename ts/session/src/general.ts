/** The module of the functions every session offers. */
import * as Effect from "effect/Effect"
import { fileURLToPath } from "node:url"
import { bash } from "./bash.ts"
import type { General } from "./general-surface.ts"
import type { Example, SessionModule } from "./session-module.ts"

const SELF = fileURLToPath(import.meta.url)

const EXAMPLES: ReadonlyArray<Example> = [
  {
    topic: "session",
    title: "Keep a value, then look at a part of it in the next call",
    code: `
const rows = yield* Effect.succeed([{ id: "a", ok: true }, { id: "b", ok: false }])
rows.length

// the next call
rows.filter((row) => !row.ok)`
  },
  {
    topic: "session",
    title: "Load a file of the workspace, again after a change",
    code: `
import * as helpers from "./helpers.ts"
Object.keys(helpers)`
  },
  {
    topic: "session",
    title: "Handle an expected error and go on",
    code: `
const read = yield* Effect.fail("no answer").pipe(Effect.catch((error) => Effect.succeed(\`failed: \${error}\`)))
read`
  },
  {
    topic: "session",
    title: "Run a shell command and use what it wrote",
    code: `
const status = yield* bash("git status --short")
status.code === 0 ? status.output.split("\\n").length : 0`
  },
  {
    topic: "long calls",
    title: "Follow a call that answered Running, then take its value",
    code: `
calls().filter((call) => call.state === "running")

// the next call
print(output("r3"))
yield* wait("r3")`
  }
]

export const general: SessionModule = {
  name: "general",
  summary: "the session itself",
  surface: { file: fileURLToPath(new URL("./general-surface.ts", import.meta.url)), interface: "General" },
  packages: [{ name: "effect", from: SELF }],
  examples: EXAMPLES,
  make: (host) =>
    Effect.sync(() => {
      const functions: General = {
        help: (...about) => host.help(about),
        examples: (...topics) => host.examples(topics),
        calls: host.calls,
        output: host.output,
        wait: (id, bound) => host.wait(id, typeof bound === "number" ? bound : bound?.seconds),
        bash: (command) => bash(command, host.workspace, host.write),
        print: (...values) => host.print(values.map(host.shown).join(" "))
      }
      return { ...functions }
    })
}
