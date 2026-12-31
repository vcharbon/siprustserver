/** Sessions whose opener, socket or process was lost: each is found again, ended, or replaced. */
import { Detached } from "@sip/toolchain/detached"
import * as Effect from "effect/Effect"
import * as Fiber from "effect/Fiber"
import * as fs from "node:fs"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { expect, it } from "vitest"
import { SessionClient } from "../src/session-client.ts"
import { SessionDirectory } from "../src/session-directory.ts"
import { ask, endIfRunning, ROOMY, runs, underRoot } from "./process-harness.ts"

it("finds the session that a client left while it opened, and serves it", () =>
  underRoot((root) =>
    Effect.gen(function*() {
      const opens = path.join(root, "opens")
      const directory = SessionDirectory.directoryOf(root, "s-named")
      const standing = SessionClient.standing(root, "s-named", {
        workspace: root,
        modules: [fileURLToPath(new URL("./fixtures/slow-opening.ts", import.meta.url))],
        options: { opens }
      })
      const left = yield* Effect.forkChild(standing)
      while (!(yield* Detached.running(directory))) {
        expect(left.pollUnsafe()).toBeUndefined()
        yield* Effect.sleep("20 millis")
      }
      yield* Fiber.interrupt(left)
      fs.writeFileSync(opens, "")
      const found = yield* Effect.exit(standing)
      expect(found).toMatchObject({ _tag: "Success", value: { id: "s-named" } })
      expect(yield* Effect.exit(ask(root, "s-named", "opened()"))).toMatchObject({ _tag: "Success", value: { _tag: "Done", value: "true" } })
    })
  ))

it("kills, on a stop, a session that runs and cannot be reached", () =>
  underRoot((root) =>
    Effect.gen(function*() {
      const record = yield* SessionClient.open(root, { workspace: root })
      fs.rmSync(SessionDirectory.socketOf(SessionDirectory.directoryOf(root, record.id)))
      expect(yield* Effect.exit(SessionClient.stop(root, record.id, record.id, ROOMY))).toMatchObject({
        _tag: "Success",
        value: { said: expect.stringContaining("its process is killed"), sessionEnded: true }
      })
      expect(yield* SessionDirectory.alive(record)).toBe(false)
    })
  ))

it("ends what a session that died had started, when it opens again and when it is stopped", () =>
  underRoot((root) =>
    Effect.gen(function*() {
      const standing = SessionClient.standing(root, "s-named", { workspace: root })
      const orphaned = Effect.gen(function*() {
        const record = yield* standing
        const answer = yield* ask(root, "s-named", "import { spawn } from \"node:child_process\"\nspawn(\"sleep\", [\"3600\"], { stdio: \"ignore\" }).pid")
        const child = Number(answer._tag === "Done" ? answer.value : answer._tag)
        yield* Effect.addFinalizer(() => Effect.sync(() => endIfRunning(child)))
        process.kill(record.pid, "SIGKILL")
        while (yield* SessionDirectory.alive(record)) yield* Effect.sleep("20 millis")
        expect(yield* runs(child)).toBe(true)
        return child
      })
      const first = yield* orphaned
      yield* standing
      expect(yield* runs(first)).toBe(false)
      const second = yield* orphaned
      expect(yield* Effect.flip(SessionClient.stop(root, "s-named", "s-named", ROOMY))).toMatchObject({ _tag: "SessionEnded" })
      expect(yield* runs(second)).toBe(false)
    })
  ))
