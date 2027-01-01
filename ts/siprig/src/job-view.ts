/** A job as a session's code reads it: its row, its log, and once it is over what it found. */
import { Job, JobLines } from "@sip/corpus"
import { CampaignRuns, Jobs } from "@sip/store"
import { Detached } from "@sip/toolchain"
import type * as Context from "effect/Context"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import { inspect } from "node:util"
import { FuzzFailures, type Reader } from "./fuzz-failures.ts"
import { FuzzJob } from "./fuzz-job.ts"
import { FuzzRun } from "./fuzz-run.ts"
import { JobUnread } from "./job-errors.ts"
import { laneRunOf } from "./job-results.ts"
import type { FuzzFailure, JobInfo, RunResult } from "./job-surface.ts"

/** What a job is read with. */
export interface Read {
  /** The session tree the jobs' records are in. */
  readonly sessions: string
  /** What reads and places the calls of the lane `lane`. */
  readonly readerOn: (lane: string) => Reader
  readonly progress: (line: string) => Effect.Effect<void>
  readonly context: Context.Context<Jobs.Service | CampaignRuns.Service | FileSystem.FileSystem>
}

const LOG_LINES = 50

/** Where a job is read from its number. */
export const pageOf = (id: number): string => `/jobs/${id}`

const LOG = "`log()` of the job says why."

const STATES = { queued: "queued", running: "running", done: "done", failed: "failed", interrupted: "stopped", died: "died" } as const

const unreadable = (error: { readonly message: string }) => new JobUnread({ detail: `the store does not answer: ${error.message}`, next: "Start the store, then ask again." })

const isOver = ({ state }: Pick<JobInfo, "state">): boolean => state !== "queued" && state !== "running"

class JobView implements JobInfo {
  readonly id: number
  readonly kind: string
  readonly over: number
  readonly planned: number
  readonly page: string
  declare readonly waitsFor?: string
  declare readonly audio?: boolean
  readonly #row: Jobs.Row
  readonly #read: Read

  constructor({ job, progress }: Jobs.Detail, readonly state: JobInfo["state"], read: Read) {
    this.id = job.id
    this.kind = job.kind
    this.over = progress.landed
    this.planned = progress.total
    this.page = pageOf(job.id)
    if (job.waitingOn !== null) this.waitsFor = job.waitingOn
    const { audio } = job.args
    if (job.kind === "fuzz" && typeof audio === "boolean") this.audio = audio
    this.#row = job
    this.#read = read
  }

  /** How far it is, on one line. */
  get line(): string {
    const units = this.kind === "fuzz" ? "calls" : this.kind === "campaign" ? "cases" : "units"
    const lane = this.#row.lane === null ? "" : ` on ${this.#row.lane}`
    return `job ${this.id}, ${this.kind}${lane}: ${this.state}, ${this.over} of ${this.planned} ${units} over${this.waitsFor === undefined ? "" : `, waits for ${this.waitsFor}`}${this.audio === false ? `, ${JobLines.SILENT}` : ""}`
  }

  ended(): Effect.Effect<JobInfo, JobUnread> {
    if (isOver(this)) return Effect.succeed(this)
    return Effect.andThen(
      Effect.andThen(this.#read.progress(this.line), Effect.sleep("1 second")),
      Effect.flatMap(viewOf(this.id, this.#read), (now) => now.ended())
    )
  }

  log(lines = LOG_LINES): Effect.Effect<string, JobUnread> {
    const { logPath } = this.#row
    if (logPath === null) return Effect.fail(new JobUnread({ detail: `the job ${this.id} was run by hand and keeps no log`, next: "Its terminal has it." }))
    return Effect.flatMap(FileSystem.FileSystem, (fs) => fs.readFileString(logPath)).pipe(
      Effect.map((text) => Detached.unstamped(text).trimEnd().split("\n").slice(-lines).join("\n")),
      Effect.mapError(({ message }) => new JobUnread({ detail: message, next: `Its page is ${this.page}.` })),
      Effect.provideContext(this.#read.context)
    )
  }

  /** Fails where the job is no `kind` job, or is not over. */
  #holds(kind: string): Effect.Effect<void, JobUnread> {
    if (this.kind !== kind) return Effect.fail(new JobUnread({ detail: `the job ${this.id} is a ${this.kind} job, not a ${kind} job`, next: "Name another job." }))
    return isOver(this)
      ? Effect.void
      : Effect.fail(new JobUnread({ detail: `the job ${this.id} is not over: ${this.line}`, next: "Wait for its end with `ended()`, then ask what that answers." }))
  }

  result(): Effect.Effect<ReadonlyArray<RunResult>, JobUnread> {
    return Effect.gen({ self: this }, function*() {
      yield* this.#holds("campaign")
      const runs = yield* CampaignRuns.Service
      const held = yield* Effect.mapError(runs.ofJob(this.id), unreadable)
      if (held === null) return yield* new JobUnread({ detail: `the job ${this.id} ran no case`, next: LOG })
      const [run] = yield* Effect.mapError(runs.read(held.capture, { ids: [held.run], about: false }), unreadable)
      return yield* Effect.forEach(run?.lanes ?? [], laneRunOf)
    }).pipe(Effect.provideContext(this.#read.context))
  }

  failures(): Effect.Effect<ReadonlyArray<FuzzFailure>, JobUnread> {
    return Effect.gen({ self: this }, function*() {
      yield* this.#holds("fuzz")
      const dir = FuzzJob.directoryOf(Job.jobDir(this.#read.sessions, this.id))
      if (this.state === "stopped") return yield* new JobUnread({ detail: `the job ${this.id} was stopped, and a call that is cut short tells nothing of the system`, next: "Start it again with fewer calls." })
      if (!(yield* FuzzRun.isJudged(dir))) return yield* new JobUnread({ detail: `the job ${this.id} judged no call`, next: LOG })
      const reader = this.#read.readerOn(String(this.#row.args["lane"]))
      return FuzzFailures.failuresOf(yield* FuzzFailures.judgedIn(dir), dir, reader, Effect.provideContext(this.#read.context))
    }).pipe(Effect.provideContext(this.#read.context))
  }

  [inspect.custom](): string {
    const next = !isOver(this)
      ? "`ended()` waits for its end"
      : this.state === "failed" || this.state === "died"
      ? "`log()` says why"
      : this.kind === "campaign"
      ? "`result()` gives the result of each lane"
      : this.kind !== "fuzz"
      ? undefined
      : this.state === "stopped"
      ? "a stopped job lists no failure: `log()` says how far it came"
      : "`failures()` lists the ways its calls failed"
    return [this.line, `  ${this.page}`, ...(next === undefined ? [] : [`  ${next}`])].join("\n")
  }
}

/** The job `id` as it stands: a running one whose process is gone as that ended. */
export const viewOf = (id: number, read: Read): Effect.Effect<JobInfo, JobUnread> =>
  Effect.gen(function*() {
    const asked = Effect.flatMap(Jobs.Service, (jobs) => jobs.show(id))
    const shown = yield* Effect.flatMap(asked, (found) =>
      found === null ? Effect.succeed(found) : Effect.flatMap(Job.closedStopped(found.job), (closed) => (closed ? asked : Effect.succeed(found)))).pipe(Effect.mapError(unreadable))
    if (shown === null) return yield* new JobUnread({ detail: `there is no job ${id}`, next: "The page /jobs of the site lists the jobs." })
    const live = shown.job.status === "running" ? yield* Job.liveness(shown.job) : undefined
    return new JobView(shown, STATES[live?._tag === "ended" ? live.close.status : shown.job.status], read)
  }).pipe(Effect.provideContext(read.context))

export * as JobView from "./job-view.ts"
