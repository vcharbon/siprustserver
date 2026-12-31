/** What a session runs calls with, as its code sees it. */
import type { CallView } from "@sip/rig/call-view"
import type { CompiledCell } from "@sip/rig/compiled-cell"
import type * as Effect from "effect/Effect"
import type { CaseBroken, LaneHeld, LaneUnknown, LaneUnready } from "./run-errors.ts"

/** One case, as `defineBasicCase` and `load` give it: a call or several, what each party sends, what it expects, and in `check` what its own code finds wrong with the finished call. */
export type Case = CompiledCell

export type { CallView, CaseCheck, Checks, Heard, Leg, ListenerAudio, Message } from "@sip/rig/call-view"

export type { CaseBroken, LaneHeld, LaneUnknown, LaneUnready } from "./run-errors.ts"

export type RunError = LaneHeld | LaneUnready | LaneUnknown | CaseBroken

export interface LaneInfo {
  readonly id: string
  /** `simulated`: a call takes no real time. */
  readonly clock: "real" | "simulated"
  /** The system under test, and the numbers it takes a call to where its lane file says so. */
  readonly target: string
  /** Calls at once. */
  readonly concurrency: number
  /** `idle`: this session keeps its system up between two runs. */
  readonly state: "free" | "running" | "idle" | "held" | "refused"
  /** Who holds it and since when, or why it is refused. */
  readonly detail?: string
  /** The last result of this session on it, one that was stopped included. */
  readonly last?: RunResult
}

export interface RunOptions {
  /** `lanes()` lists them. */
  readonly lane: string
  /** How many times each case runs, 1 by default. */
  readonly times?: number
  /** Calls at once: the lane's own number by default, and at most. */
  readonly concurrency?: number
  /** Seconds a party waits for a message it expects, and the calls for their end, 10 by default. A wait that the case itself states (a hold, a ring time) keeps its value and comes on top. */
  readonly within?: number
  /** Whose audio is kept in the bundle, on a lane that carries media: none by default. */
  readonly audio?: "none" | "failing" | "all"
}

export interface RunResult {
  readonly lane: string
  readonly passed: number
  /** The cases with the status `failure` or `error`. */
  readonly failed: number
  readonly skipped: number
  readonly stopped: number
  /** In the order of the cases. A case that runs several times has one per run, its name ending with `-2`, `-3`... */
  readonly results: ReadonlyArray<CaseResult>
  /** The bound of the waits, in seconds; absent for a campaign, which puts none. */
  readonly within?: number
  /** Calls the system held before the first one of this run; absent where the lane does not tell. */
  readonly openBefore?: number
  /** Why nobody talked where `audio` was asked for, why calls went one after another or waited for their number, and what happened to the lane: its system stood again and why, its file changed since it stands, calls left in it, the wait for calls it already held. */
  readonly notes: ReadonlyArray<string>
}

/** One thing that failed. */
export interface Failure {
  /** What was checked, and on which message or claim: `A final status`, `B1 INVITE header(P-Asserted-Identity)`, `claim media`; `case-check` for the case's own code. */
  readonly check: string
  readonly expected?: string
  readonly seen?: string
  /** The RFC rule broken, where that is what failed. */
  readonly rfc?: string
}

export interface CaseResult extends CallView {
  readonly case: string
  /** `error`: no verdict could be given. `skipped`: the lane cannot run the case, or checks nothing of one of its claims. */
  readonly status: "pass" | "failure" | "error" | "skipped" | "stopped"
  readonly failures: ReadonlyArray<Failure>
  /** What was checked of its calls, passed or not, by name: `call` for the messages it expects, `rfc-audit`, `call-records`, `case-check` for the case's own code. Without `case-check`, no check in code ran. */
  readonly checked: ReadonlyArray<string>
  /** Calls or legs still open when the case was stopped. */
  readonly leftOpen: ReadonlyArray<string>
  /** The directory of the run's files: recording, logs, `verdict.json`, which says `failed` of a call that was stopped. Where `audio` was asked for, `media/` has the WAV file of all that each party received (`audio`), and one for each stretch of talk, its index in the `media.json` of the directory in its name. */
  readonly bundle: string
}

/** One part of a message that differs, with its value on each side, masked as `compare` states: `request-uri`, a header by its name, `sdp`, `body`. Of a text of several lines, those from the first that differs to the last. */
export interface Difference {
  readonly field: string
  readonly a?: string
  readonly b?: string
}

export interface MessageComparison {
  readonly leg: string
  /** `INVITE`, `200 INVITE`. */
  readonly message: string
  /** The side that alone has the message. */
  readonly only?: "a" | "b"
  /** What differs between the two messages. */
  readonly differences: ReadonlyArray<Difference>
}

/** A reason that one side alone has. */
export interface FailureComparison {
  readonly only: "a" | "b"
  readonly failure: Failure
}

export interface CaseComparison {
  readonly case: string
  readonly a: CaseResult["status"] | "absent"
  readonly b: CaseResult["status"] | "absent"
  /** The reasons one side alone has. */
  readonly failures: ReadonlyArray<FailureComparison>
  /** The messages one side alone has, and those that differ. */
  readonly messages: ReadonlyArray<MessageComparison>
  readonly same: boolean
}

export interface RunComparison {
  /** The lane of each side. */
  readonly a: string
  readonly b: string
  readonly cases: ReadonlyArray<CaseComparison>
  readonly same: boolean
}

export interface Runs {
  /** The lanes cases run on: the clock of each, its system, who holds it, and the last result this session had there. */
  lanes(): Effect.Effect<ReadonlyArray<LaneInfo>>
  /** The cases of a file of the workspace, its default export, each with its check in code: an `import` of the file brings its cases without their checks. A check is stated by the `case` of its cells, where the file exports `checks: Checks`. The file is read again each time, and its types are checked. */
  load(file: string): Effect.Effect<ReadonlyArray<Case>, CaseBroken>
  /** Runs cases on a lane and gives a result for each: a case that fails is a result, not an error. What no expectation of a case can say, its check in code says: `examples("check")`. A message that no stack would write is sent with `lines`, `omit` or `sendRaw` of `CallFlow`: the page `examples("run")` names. How long a call rings and lasts is there too, and who heard whom in `examples("audio")` where a lane carries media. The lane's system stays up for the next run, until `stop` of `lane:<id>`, another run that needs it, or a long idle time. Runs on different lanes go side by side, runs on one lane one after the other. When its call `r5` is stopped, `yield* wait("r5")` has the result so far as its `value`, also after other runs; the stop ends each call from both parties at once, so a case with the CANCEL or the BYE of one party is what shows how the system treats it. */
  run(cases: Case | ReadonlyArray<Case>, options: RunOptions): Effect.Effect<RunResult, RunError>
  /**
   * Two results side by side, of one case each or of whole runs: the status on each side, the reasons and the messages that one side alone has, and all that differs in the other messages.
   * What changes with each call or each lane is masked:
   * the hosts of SIP URIs, IP addresses and ports, but not those of a hold: the addresses 0.0.0.0 and ::, a name under .invalid, the port 0;
   * tags, Call-IDs, Session-IDs, the numbers of CSeq, RSeq and RAck, dates, Content-Length, the boundary of a multipart body;
   * a Via but its transport, and in a Contact, a route or the Request-URI of a dialog the value of each URI parameter that no RFC defines;
   * in a session description the session id and version, ICE values, SSRCs, TLS ids and keys; digests and signatures.
   * A header that the rig stamps on what it sends to reach a lane has its value masked, so a system that relays it differs from one that does not. The run configuration in each case's bundle says which headers.
   * Between two lanes, what each lane's dial wrote is left out: those headers on what the rig sent, a relayed one that the other lane's dial does not write, and a Request-URI that holds no user but the address such a header states, compared as the user the case dialled.
   * The time of the messages and the order of their headers are not compared.
   */
  compare: {
    (a: RunResult, b: RunResult): RunComparison
    (a: CaseResult, b: CaseResult): CaseComparison
  }
}
