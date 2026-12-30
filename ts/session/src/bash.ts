/** A shell command run by a session's code. */
import { NodeFileSystem, NodeStream } from "@effect/platform-node"
import * as Effect from "effect/Effect"
import * as Fiber from "effect/Fiber"
import * as Stream from "effect/Stream"
import { type ChildProcessByStdio, spawn } from "node:child_process"
import { constants } from "node:os"
import type { Readable } from "node:stream"
import { inspect } from "node:util"
import type { BashResult } from "./general-surface.ts"
import { SessionGroup } from "./session-group.ts"

/** A {@link BashResult} that shows its exit code alone, its output being printed. */
class Ended implements BashResult {
  constructor(readonly code: number, readonly output: string) {}
  [inspect.custom](): string {
    return `exit ${this.code}`
  }
}

/** How long the output is read once the command ended: a process it left behind may hold it open. */
const DRAINS = "1 second"

/** Runs its argument with both outputs in one, in the order they were written. */
const ONE_OUTPUT = "exec 2>&1; exec bash -c \"$1\""

interface Running {
  readonly child: ChildProcessByStdio<null, Readable, null>
  /** The exit code, 128 and the signal's number where one ended it. */
  readonly ended: Promise<number>
}

const started = (command: string, cwd: string): Running => {
  const child = spawn("bash", ["-c", ONE_OUTPUT, "bash", command], { cwd, stdio: ["ignore", "pipe", "ignore"] })
  const ended = new Promise<number>((resolve, reject) => {
    child.once("error", reject)
    child.once("exit", (code, signal) => resolve(code ?? 128 + constants.signals[signal!]))
  })
  return { child, ended }
}

const stopped = ({ child }: Running) =>
  child.pid === undefined || child.exitCode !== null || child.signalCode !== null
    ? Effect.void
    : SessionGroup.endBelow(child.pid).pipe(Effect.provide(NodeFileSystem.layer))

/**
 * `command` run in `cwd`, each line of its output given to `print` by the
 * calling fiber. An interruption ends the command and what it started; what a
 * command that ended left running stays in the session's process group.
 */
export const bash = (command: string, cwd: string, print: (line: string) => void): Effect.Effect<BashResult> =>
  Effect.acquireUseRelease(
    Effect.sync(() => started(command, cwd)),
    ({ child, ended }) =>
      Effect.gen(function*() {
        const lines: Array<string> = []
        const reading = yield* NodeStream.fromReadable({ evaluate: () => child.stdout, closeOnDone: false }).pipe(
          Stream.decodeText(),
          Stream.splitLines,
          Stream.runForEach((line) =>
            Effect.sync(() => {
              lines.push(line)
              print(line)
            })
          ),
          Effect.forkChild
        )
        const code = yield* Effect.promise(() => ended)
        yield* Fiber.await(reading).pipe(Effect.timeoutOption(DRAINS))
        yield* Fiber.interrupt(reading)
        child.stdout.resume()
        return new Ended(code, lines.join("\n"))
      }),
    stopped
  )
