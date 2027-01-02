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

const processes = Effect.fn("SessionGroup.processes")(function*() {
  const fs = yield* FileSystem.FileSystem
  const pids = (yield* fs.readDirectory("/proc").pipe(Effect.orElseSucceed(() => []))).filter((name) => /^\d+$/.test(name))
  return (yield* Effect.forEach(pids, processOf)).filter((one) => one !== undefined)
})

/** The processes of the group that the supervisor of `directory` leads, or led until it ended; none once its pid is another process's. */
const groupOf = Effect.fn("SessionGroup.groupOf")(function*(directory: string) {
  const supervisor = yield* Liveness.recorded(path.join(directory, "pid"))
  if (supervisor === undefined) return []
  const ticks = yield* Liveness.ticksOf(supervisor.pid)
  if (ticks !== undefined && ticks !== supervisor.ticks) return []
  return (yield* processes()).filter((one) => one.group === supervisor.pid)
})

/** The processes the session of `directory` started that still run. */
const started = (directory: string) =>
  Effect.map(groupOf(directory), (all) => all.filter(({ group, parent, pid }) => pid !== group && parent !== group))

const signal = (pid: number, name: NodeJS.Signals) => Effect.ignore(Effect.try(() => process.kill(pid, name)))

/** How long a process has to end by itself once told to. */
const ENDS = "2 seconds"

/** Ends the processes `running` answers: a SIGTERM, then a SIGKILL. */
const ended = Effect.fn("SessionGroup.ended")(function*<R>(running: Effect.Effect<ReadonlyArray<Process>, never, R>) {
  const gone = Effect.gen(function*() {
    while ((yield* running).length > 0) yield* Effect.sleep("20 millis")
  })
  yield* Effect.forEach(yield* running, ({ pid }) => signal(pid, "SIGTERM"))
  yield* gone.pipe(Effect.timeoutOption(ENDS))
  yield* Effect.forEach(yield* running, ({ pid }) => signal(pid, "SIGKILL"))
  yield* gone.pipe(Effect.timeoutOption(ENDS))
})

/** Ends every process that the session of `directory` started and that still runs in its group. A job leads a group of its own and goes on. */
export const endStarted = (directory: string) => ended(started(directory))

/** Ends the session of `directory`, its supervisor and all it started. */
export const endAll = (directory: string) => ended(groupOf(directory))

/** Ends the process `pid` with every process below it now, one whose parent ends meanwhile too. */
export const endBelow = Effect.fn("SessionGroup.endBelow")(function*(pid: number) {
  const below = new Set([pid])
  const running = Effect.map(processes(), (all) => {
    for (let known = 0; known < below.size;) {
      known = below.size
      for (const one of all) if (below.has(one.parent)) below.add(one.pid)
    }
    return all.filter((one) => below.has(one.pid))
  })
  yield* ended(running)
})

export * as SessionGroup from "./session-group.ts"
