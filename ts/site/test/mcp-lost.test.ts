/** What becomes of a call whose client went away before the answer. */
import { Effect, Fiber } from "effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { expect, it } from "vitest"
import { client, inWorkspace } from "./mcp-client.ts"

const until = (holds: () => boolean) =>
  Effect.gen(function*() {
    while (!holds()) yield* Effect.sleep("20 millis")
  })

it("runs the code of a client that left while its session opened, and says where it went", () =>
  inWorkspace("[mcp]\n", (root) =>
    Effect.gen(function*() {
      const { call, ended } = yield* client(root)
      const sessions = path.join(root, "runs/mcp")
      const opened = () => (fs.existsSync(sessions) ? fs.readdirSync(sessions) : [])
      const code = "import * as fs from \"node:fs\"\nprint(\"placed\")\nfs.writeFileSync(\"ran\", \"\")"
      const left = yield* Effect.forkChild(call("run_code", { code }))
      yield* until(() => opened().length > 0)
      yield* Fiber.interrupt(left)
      const [session] = opened()
      yield* until(() => fs.existsSync(path.join(root, "ran")))
      expect(yield* call("run_code", { code: "1", session: "?" })).toMatch(
        new RegExp(`^error SessionUnknown: there is no session \\?\nnext: .*The sessions that run:\n${session}, last called at \\S+: \`import \\* as fs`)
      )
      expect(yield* ended("run_code", { code: "output(\"r1\")", session })).toContain("placed")
    })
  ))
