/** The sessions the MCP tools run in: which one a call goes to, opened where it is needed, and what a stop's target names. */
import { type OpenOptions, SessionClient, type SessionNotOpened, type SessionRecord } from "@sip/session"
import { Clock, Duration, Effect, Fiber, Option, Schema, Semaphore } from "effect"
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

/** A session that is not open when its call has to be answered. */
export class SessionOpening extends Schema.TaggedError<SessionOpening>()("SessionOpening", { id: Schema.String, next: Schema.String }) {
  override get message(): string {
    return `session ${this.id} is still opening`
  }
}

const TARGETS = "A target is `r12` with the session of that call, a session as `s-7f3a`, `lane:<name>` or `job:812`."

const JOB = /^job:(\d+)$/
const LANE = /^lane:(.+)$/
const CALL = /^r\d+$/

export interface Call {
  readonly session?: string | undefined
  readonly wait?: number | undefined
}

/**
 * The sessions under `root`, each opened with `options`; a job is stopped
 * through `jobs`. An opening and a call belong to the scope this is made in:
 * they go on when the request that asked for them ends.
 */
export const make = Effect.fn("McpSessions.make")(function*(root: string, options: OpenOptions, jobs: Pick<JobConsole.Interface, "stop">) {
  const site = yield* Effect.scope
  const oneOpening = yield* Semaphore.make(1)
  type Opening = Fiber.Fiber<SessionRecord, SessionNotOpened>
  const openings = new Map<string, Opening>()

  /** `open` started as the opening of the session `id`, which the calls that name it meanwhile wait for. */
  const opened = Effect.fn("McpSessions.opened")(function*<R>(id: string, open: Effect.Effect<SessionRecord, SessionNotOpened, R>) {
    const opening: Opening = yield* open.pipe(
      Effect.ensuring(Effect.sync(() => openings.delete(id))),
      Effect.forkIn(site)
    )
    openings.set(id, opening)
    return opening
  })

  /** `code` run in the session `id` once `opening` is over; the time that takes is part of the wait. */
  const evaluated = (id: string, opening: Opening | undefined, code: string, wait = WAIT_S) =>
    Effect.gen(function*() {
      const asked = yield* Clock.currentTimeMillis
      if (opening !== undefined) yield* Fiber.join(opening)
      const left = Math.min(wait, MAX_WAIT_S) - ((yield* Clock.currentTimeMillis) - asked) / 1000
      return yield* SessionClient.evaluate(root, id, code, { wait: Math.max(0, left) })
    }).pipe(Effect.forkIn(site))

  /** The answer of `call`; an opening that outlasts what a client waits for a request is told instead. */
  const answered = <A, E>(id: string, opening: Opening | undefined, call: Fiber.Fiber<A, E>) =>
    Effect.gen(function*() {
      if (opening !== undefined && Option.isNone(yield* Fiber.await(opening).pipe(Effect.timeoutOption(Duration.seconds(MAX_WAIT_S))))) {
        return yield* new SessionOpening({ id, next: `The code runs in it once it is open. Call run_code with session ${id} and code \`calls()\` to find it.` })
      }
      return yield* Fiber.join(call)
    })

  const run = ({ code, session, wait }: Call & { readonly code: string }) =>
    Effect.uninterruptibleMask((restore) =>
      Effect.gen(function*() {
        const id = session ?? (yield* SessionClient.freeId(root))
        const opening = session === undefined ? yield* opened(id, SessionClient.open(root, { ...options, id })) : openings.get(id)
        return yield* restore(answered(id, opening, yield* evaluated(id, opening, code, wait)))
      })
    )

  const shell = ({ command, session, wait }: Call & { readonly command: string }) =>
    Effect.uninterruptibleMask((restore) =>
      Effect.gen(function*() {
        const id = session ?? SHELL_SESSION
        const opening = session === undefined
          ? yield* opened(id, SessionClient.standing(root, id, options).pipe(oneOpening.withPermits(1)))
          : openings.get(id)
        return yield* restore(answered(id, opening, yield* evaluated(id, opening, `yield* bash(${JSON.stringify(command)})`, wait)))
      })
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
    if (!CALL.test(target)) {
      return yield* SessionClient.stop(root, target, target).pipe(
        Effect.catchTag("SessionUnknown", () => new NotStopped({ detail: `there is no ${target} to stop`, next: TARGETS }))
      )
    }
    if (session !== undefined) return yield* SessionClient.stop(root, session, target)
    return yield* new NotStopped({ detail: `${target} is a call of a session`, next: "State the session of the call too." })
  })

  return { run, shell, stop }
})

export type Interface = Effect.Success<ReturnType<typeof make>>

export * as McpSessions from "./mcp-sessions.ts"
