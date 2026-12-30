/**
 * The process group of a session: the supervisor that `Detached` starts leads
 * it, runs the session's process and stamps its log. What else is in it, the
 * session's code started.
 */
import { Liveness } from "@sip/toolchain/liveness"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as path from "node:path"

interface Process {
  readonly pid: number
  readonly parent: number
  readonly group: number
}

/** The process `/proc/<pid>/stat` states; undefined for one that ended. */
const processOf = Effect.fn("SessionGroup.processOf")(function*(pid: string) {
  const fs = yield* FileSystem.FileSystem
  const stat = yield* fs.readFileString(`/proc/${pid}/stat`).pipe(Effect.orElseSucceed(() => undefined))
  if (stat === undefined) return undefined
  const [state, parent, group] = stat.slice(stat.lastIndexOf(")") + 2).split(" ")
  return state === "Z" || state === "X" ? undefined : { pid: Number(pid), parent: Number(parent), group: Number(group) } satisfies Process
})

/** The processes the session of `directory` started that still run. */
const started = Effect.fn("SessionGroup.started")(function*(directory: string) {
  const fs = yield* FileSystem.FileSystem
  const supervisor = (yield* Liveness.recorded(path.join(directory, "pid")))?.pid
  const pids = (yield* fs.readDirectory("/proc").pipe(Effect.orElseSucceed(() => []))).filter((name) => /^\d+$/.test(name))
  const processes = yield* Effect.forEach(pids, processOf)
  return processes.filter((one) => one !== undefined).filter((one) => one.group === supervisor && one.pid !== supervisor && one.parent !== supervisor)
})

const signal = (pid: number, name: NodeJS.Signals) => Effect.ignore(Effect.try(() => process.kill(pid, name)))

/** How long a process has to end by itself once told to. */
const ENDS = "2 seconds"

/** Ends every process that the session of `directory` started and that still runs in its group: a SIGTERM, then a SIGKILL. */
export const endStarted = Effect.fn("SessionGroup.endStarted")(function*(directory: string) {
  const gone = Effect.gen(function*() {
    while ((yield* started(directory)).length > 0) yield* Effect.sleep("20 millis")
  })
  yield* Effect.forEach(yield* started(directory), ({ pid }) => signal(pid, "SIGTERM"))
  yield* gone.pipe(Effect.timeoutOption(ENDS))
  yield* Effect.forEach(yield* started(directory), ({ pid }) => signal(pid, "SIGKILL"))
  yield* gone.pipe(Effect.timeoutOption(ENDS))
})

export * as SessionGroup from "./session-group.ts"
