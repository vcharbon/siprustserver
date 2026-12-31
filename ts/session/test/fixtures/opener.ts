/** Opens a session under the root its line names, calls it once, prints its id and ends. */
import { NodeRuntime, NodeServices } from "@effect/platform-node"
import * as Effect from "effect/Effect"
import { SessionClient } from "../../src/session-client.ts"

const root = process.argv[2]!

Effect.gen(function*() {
  const { id } = yield* SessionClient.open(root, { workspace: root })
  yield* SessionClient.evaluate(root, id, "print(\"printed\")\nconst kept = \"by the opener\"", { wait: 50, answers: "2 minutes" })
  process.stdout.write(`${id}\n`)
}).pipe(Effect.provide(NodeServices.layer), NodeRuntime.runMain)
