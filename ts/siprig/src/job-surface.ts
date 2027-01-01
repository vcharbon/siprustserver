/** The jobs a session starts and reads, as its code sees them. */
import type * as Effect from "effect/Effect"
import type { JobRefused, JobUnread } from "./job-errors.ts"
import type { LaneHeld, LaneUnready } from "./run-errors.ts"
import type { RunResult } from "./run-surface.ts"

export type { JobRefused, JobUnread } from "./job-errors.ts"
export type { LaneHeld, LaneUnready } from "./run-errors.ts"
export type { RunResult } from "./run-surface.ts"

export interface StartedJob {
  readonly id: number
  readonly kind: "campaign" | "fuzz"
  /** Its page on the site. */
  readonly page: string
}

export interface FuzzOptions {
  /** A lane whose file states `[fuzz]`: on the real clock where its system sends the calls, on the simulated clock the program that hosts the system and places them. One that does not refuses the job and says what to add. */
  readonly lane: string
  /** What to draw among, in the words a failure's `draw` starts with: `"end=caller-bye|callee-bye,talk=short,1xx!=reliable"`. By default every call that the lane's file says its system can pass (`[fuzz]`). */
  readonly cells?: string
  /** 100 by default. */
  readonly calls?: number
  /** Calls started in a second, 5 by default. It paces nothing on the simulated clock. */
  readonly cps?: number
  /** The same seed draws the same calls. A new one by default, which the job's log states. */
  readonly seed?: number | string
  /** The parties talk, and what each heard is judged. By default as the lane's file says (`[fuzz]` `audio`), and not where it says nothing. */
  readonly audio?: boolean
}

/** One way the calls of a fuzz job failed. */
export interface FuzzFailure {
  /** The calls that failed so. */
  readonly count: number
  /** The seed of the first of them, which the functions below are about. */
  readonly seed: string
  /** What failed. */
  readonly line: string
  /** What that call was drawn as: its cell, then what is odd in its messages. */
  readonly draw: string
  /** That call as a text diagram, what the simulated network lost or repeated marked. */
  ladder(): Effect.Effect<string, JobUnread>
  /** Places that call again, once or `times` times. */
  replay(options?: { readonly times?: number }): Effect.Effect<FuzzReplay, FuzzError>
  /** Finds what that call needs to fail so: it takes away a part of it at a time, in seconds, or minutes where the failure is a wait that ran out. `times` calls a step, 3 by default: more where it fails only sometimes. */
  minimise(options?: { readonly times?: number }): Effect.Effect<FuzzCause, FuzzError>
}

export type FuzzError = LaneHeld | LaneUnready | JobUnread

export interface FuzzReplay {
  readonly calls: number
  /** The calls that failed as the first one did. */
  readonly failed: number
  /** The other ways the calls failed. */
  readonly others: ReadonlyArray<FuzzFailure>
}

export interface FuzzCause {
  /** The words of the draw without which the call does not fail, or how long a plain call lasts, or how many messages it has, when it fails so too; absent where it did not fail so again, or not often enough to tell: `steps` says which. */
  readonly needs?: string
  /** What writes a case that holds these words: `examples("fuzz")` has one of `defineBasicCase`, `examples("flow")` one of `CallFlow`. `none` where a case cannot: a network that loses messages, an odd layout of a message, audio. */
  readonly form?: "defineBasicCase" | "CallFlow" | "none"
  /** Each step, and what the last one placed. */
  readonly steps: string
}

export interface JobInfo {
  readonly id: number
  readonly kind: string
  /** `failed`: it could not do its work, and `log()` says why. A case or a call that failed does not make a job `failed`. */
  readonly state: "queued" | "running" | "done" | "failed" | "stopped" | "died"
  /** The cases or the calls that are over. */
  readonly over: number
  readonly planned: number
  /** Whom it waits for. */
  readonly waitsFor?: string
  /** Of a fuzz job: whether it is to judge what the parties of its calls hear. */
  readonly audio?: boolean
  readonly page: string
  /** This job, read again once it is over. */
  ended(): Effect.Effect<JobInfo, JobUnread>
  /** The last lines of its log, 50 by default. */
  log(lines?: number): Effect.Effect<string, JobUnread>
  /** Of a campaign that is over: the result of each lane, as `run` gives it. */
  result(): Effect.Effect<ReadonlyArray<RunResult>, JobUnread>
  /** Of a fuzz job that is over: the ways its calls failed, the most frequent first. */
  failures(): Effect.Effect<ReadonlyArray<FuzzFailure>, JobUnread>
}

export interface CampaignInfo {
  readonly name: string
  readonly title: string
  /** Its case files. */
  readonly cases: ReadonlyArray<string>
  /** Those it runs on where a start names none; every lane where absent. */
  readonly lanes?: ReadonlyArray<string>
}

export interface Jobs {
  /**
   * Calls a lane's system with legal calls drawn at random, as a job: it outlives the session.
   * 1. `yield* fuzz({ lane })` answers the job's number, and `(yield* job(12)).ended()` waits for its end. `stop` of `job:12` ends its calls, then the job; a stopped job lists no failure.
   * 2. `failures()` of the job groups its failed calls. Of one, `ladder()` draws the call and `replay()` places it again. Both `replay` and `minimise` take the lane as `run` does.
   * 3. `minimise()` names the words of the draw that the failure needs. Read in the ladder what they put in the messages. Where a plain call as long fails too, or one of as many messages, it names that length or that count in place of the words: a word then only made the call longer, or added messages. Where the words stay, `steps` says what the plain calls showed, such as one that fails at its first INFO.
   * 4. To keep it, write that call as a case in a file of the workspace, in the `form` that `minimise()` names, with what the right system sends as its steps and checks. `load` and `run` it: it fails until the system is corrected. Commit the file.
   */
  fuzz(options: FuzzOptions): Effect.Effect<StartedJob, JobRefused>
  /** The job of this number as it stands: its state, how far it is, and once it is over what it found. */
  job(id: number): Effect.Effect<JobInfo, JobUnread>
  readonly campaign: {
    /** Runs a campaign as a job, kept in the history of the site: one of `campaign.list()` by its name, or case files of the workspace. On the campaign's own lanes, or on every lane, where `lanes` names none. Each case states what it claims of its call records, `claims: { "call-records": { count: 1 } }` for a call answered or refused: a file where one does not is refused whole, and the job's `log()` names the case. */
    start(nameOrFiles: string | ReadonlyArray<string>, options?: { readonly lanes?: ReadonlyArray<string> }): Effect.Effect<StartedJob, JobRefused>
    /** The campaigns of the pack and those of the workspace's configuration file (`[campaign.<name>]`). */
    list(): Effect.Effect<ReadonlyArray<CampaignInfo>, JobRefused>
  }
}
