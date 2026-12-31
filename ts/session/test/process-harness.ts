/** Sessions as real detached processes under a root of the test's own. */
import { NodeServices } from "@effect/platform-node"
import { Liveness } from "@sip/toolchain/liveness"
import * as Effect from "effect/Effect"
import type * as FileSystem from "effect/FileSystem"
import type * as Scope from "effect/Scope"
import type * as ChildProcessSpawner from "effect/unstable/process/ChildProcessSpawner"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { type OpenOptions, SessionClient } from "../src/session-client.ts"
import { SessionDirectory } from "../src/session-directory.ts"

/** Bounds no loaded box passes, for what the test expects an answer of. */
export const ROOMY = { answers: "2 minutes", stops: "2 minutes" } as const

type Services = FileSystem.FileSystem | ChildProcessSpawner.ChildProcessSpawner | Scope.Scope

/** Runs `test` over a root of its own; every session left there is killed. */
export const underRoot = <A, E>(test: (root: string) => Effect.Effect<A, E, Services>): Promise<A> =>
  Effect.gen(function*() {
    const root = yield* Effect.acquireRelease(
      Effect.sync(() => fs.mkdtempSync(path.join(os.tmpdir(), "session-"))),
      (dir) =>
        Effect.gen(function*() {
          for (const record of yield* SessionClient.list(dir)) {
            if (yield* SessionDirectory.alive(record)) process.kill(record.pid, "SIGKILL")
          }
          fs.rmSync(dir, { recursive: true, force: true })
        })
    )
    return yield* test(root)
  }).pipe(Effect.scoped, Effect.provide(NodeServices.layer), Effect.runPromise)

export const open = (root: string, options: Partial<OpenOptions> = {}) => SessionClient.open(root, { workspace: root, ...options })

/** Whether the process `pid` runs: one that ended and is not reaped does not. */
export const runs = (pid: number) => Effect.map(Liveness.ticksOf(pid), (ticks) => ticks !== undefined)

export const endIfRunning = (pid: number): void => {
  try {
    process.kill(pid, "SIGKILL")
  } catch {
    return
  }
}

export const ask = (root: string, id: string, code: string, wait = 50) => SessionClient.evaluate(root, id, code, { wait, answers: "2 minutes" })
