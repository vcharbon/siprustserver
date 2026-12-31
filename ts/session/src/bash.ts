/** A shell command run by a session's code. */
import { NodeFileSystem, NodeStream } from "@effect/platform-node"
import * as Effect from "effect/Effect"
import * as Fiber from "effect/Fiber"
import * as Stream from "effect/Stream"
import { type ChildProcessByStdio, spawn } from "node:child_process"
import { constants } from "node:os"
import type { Readable } from "node:stream"
import { inspect } from "node:util"
import { BoundedText } from "./bounded-text.ts"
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

/** The characters of a line that has not ended which wait for its end, so that another's output does not come in its middle. */
const HELD = 65_536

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

/** What a command wrote, given to `write` by whole lines, and kept. */
const written = (write: (text: string) => void) => {
  const all = new BoundedText()
  let held = ""
  const give = (text: string) => {
    all.add(text)
    write(text)
  }
  return {
    add: (text: string) => {
      held += text
      const whole = held.length > HELD ? held.length : held.lastIndexOf("\n") + 1
      if (whole === 0) return
      give(held.slice(0, whole))
      held = held.slice(whole)
    },
    /** All of it, once nothing more comes, without its last end of line. */
    end: (): string => {
      if (held !== "") {
        all.add(held)
        write(`${held}\n`)
      }
      return all.toString().replace(/\n$/, "")
    }
  }
}

/**
 * `command` run in `cwd`, its output given to `write` by the calling fiber,
 * whole lines at a time. An interruption ends the command and what it started;
 * what a command that ended left running stays in the session's process group.
 */
export const bash = (command: string, cwd: string, write: (text: string) => void): Effect.Effect<BashResult> =>
  Effect.acquireUseRelease(
    Effect.sync(() => started(command, cwd)),
    ({ child, ended }) =>
      Effect.gen(function*() {
        const output = written(write)
        const reading = yield* NodeStream.fromReadable({ evaluate: () => child.stdout, closeOnDone: false }).pipe(
          Stream.decodeText(),
          Stream.runForEach((text) => Effect.sync(() => output.add(text))),
          Effect.ensuring(Effect.sync(() => child.stdout.resume())),
          Effect.forkChild({ startImmediately: true })
        )
        const code = yield* Effect.promise(() => ended)
        yield* Fiber.await(reading).pipe(Effect.timeoutOption(DRAINS))
        yield* Fiber.interrupt(reading)
        return new Ended(code, output.end())
      }),
    stopped
  )
