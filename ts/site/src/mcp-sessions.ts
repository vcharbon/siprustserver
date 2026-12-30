/** The sessions the MCP tools run in: which one a call goes to, opened where it is needed, and what a stop's target names. */
import { type OpenOptions, SessionClient } from "@sip/session"
import { Clock, Effect, Schema, Semaphore } from "effect"
import type { JobConsole } from "./jobs.ts"

/** The session of every shell command that names none. */
export const SHELL_SESSION = "s-bash"

/** The seconds a call waits where it states none, and at most. */
const WAIT_S = 45
const MAX_WAIT_S = 50

/** A stop that found nothing under its target. */
export class NotStopped extends Schema.TaggedError<NotStopped>()("NotStopped", { detail: Schema.String, next: Schema.String }) {
  override get message(): string {
    return this.detail
  }
}

const JOB = /^job:(\d+)$/
const LANE = /^lane:(.+)$/
const CALL = /^r\d+$/

export interface Call {
  readonly session?: string | undefined
  readonly wait?: number | undefined
}

/** The sessions under `root`, each opened with `options`; a job is stopped through `jobs`. */
export const make = Effect.fn("McpSessions.make")(function*(root: string, options: OpenOptions, jobs: Pick<JobConsole.Interface, "stop">) {
  const oneOpening = yield* Semaphore.make(1)

  /** `code` run in the session `found` gives; the time that took is part of the wait. */
  const evaluated = <E, R>(found: Effect.Effect<string, E, R>, code: string, wait = WAIT_S) =>
    Effect.gen(function*() {
      const asked = yield* Clock.currentTimeMillis
      const id = yield* found
      const left = Math.min(wait, MAX_WAIT_S) - ((yield* Clock.currentTimeMillis) - asked) / 1000
      return yield* SessionClient.evaluate(root, id, code, { wait: Math.max(0, left) })
    })

  const run = ({ code, session, wait }: Call & { readonly code: string }) =>
    evaluated(session === undefined ? Effect.map(SessionClient.open(root, options), ({ id }) => id) : Effect.succeed(session), code, wait)

  const shell = ({ command, session, wait }: Call & { readonly command: string }) =>
    evaluated(
      session === undefined
        ? SessionClient.standing(root, SHELL_SESSION, options).pipe(oneOpening.withPermits(1), Effect.map(({ id }) => id))
        : Effect.succeed(session),
      `yield* bash(${JSON.stringify(command)})`,
      wait
    )

  const stopJob = (id: number) =>
    jobs.stop(id, undefined).pipe(
      Effect.mapError((error) =>
        new NotStopped({ detail: error._tag === "Site.JobMissing" ? `there is no job ${id}` : error.detail, next: "The site's /jobs page lists the jobs." })
      ),
      Effect.as(`job ${id} is told to stop`)
    )

  /** The session that holds the lane `name`. */
  const holding = Effect.fn("McpSessions.holding")(function*(name: string) {
    const holder = (yield* SessionClient.running(root)).find(({ lanes }) => lanes.includes(name))
    return holder?.id ?? (yield* new NotStopped({ detail: `no session holds the lane ${name}`, next: "Nothing is to be stopped." }))
  })

  const stop = Effect.fn("McpSessions.stop")(function*({ session, target }: { readonly target: string; readonly session?: string | undefined }) {
    const job = JOB.exec(target)?.[1]
    if (job !== undefined) return yield* stopJob(Number(job))
    const lane = LANE.exec(target)?.[1]
    if (lane !== undefined) return yield* SessionClient.stop(root, session ?? (yield* holding(lane)), target)
    if (!CALL.test(target)) return yield* SessionClient.stop(root, target, target)
    if (session !== undefined) return yield* SessionClient.stop(root, session, target)
    return yield* new NotStopped({ detail: `${target} is a call of a session`, next: "State the session of the call too." })
  })

  return { run, shell, stop }
})

export type Interface = Effect.Success<ReturnType<typeof make>>

export * as McpSessions from "./mcp-sessions.ts"
