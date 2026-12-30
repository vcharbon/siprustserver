/** What a session runs calls with, as its code sees it. */
import type { CompiledCell } from "@sip/rig/compiled-cell"
import type * as Effect from "effect/Effect"
import type { CaseBroken, LaneHeld, LaneUnknown, LaneUnready } from "./run-errors.ts"

/** One case, as `defineBasicCase` and `load` give it: a call or several, what each party sends, what it expects. */
export type Case = CompiledCell

export type { CaseBroken, LaneHeld, LaneUnknown, LaneUnready } from "./run-errors.ts"

export type RunError = LaneHeld | LaneUnready | LaneUnknown | CaseBroken

export interface LaneInfo {
  readonly id: string
  /** `simulated`: a call takes no real time. */
  readonly clock: "real" | "simulated"
  /** The system under test. */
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
  /** What happened to the lane: its system stood again and why, its file changed since it stands, calls left in it, the wait for calls it already held. */
  readonly notes: ReadonlyArray<string>
}

/** One thing that failed. */
export interface Failure {
  /** What was checked, and on which message or claim: `A final status`, `B1 INVITE header(P-Asserted-Identity)`, `claim media`. */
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
  /** Calls or legs still open when the case was stopped. */
  readonly leftOpen: ReadonlyArray<string>
  /** The directory of the run's files: recording, verdict, logs. */
  readonly bundle: string
}

export interface CallView {
  readonly legs: ReadonlyArray<Leg>
  /** Every SIP message of every leg, in the order of their time. */
  readonly messages: ReadonlyArray<Message>
  /** What each party heard; empty where no audio was judged. */
  readonly heard: ReadonlyArray<Heard>
  /** The call as a text diagram. */
  ladder(): string
}

export interface Leg {
  readonly id: string
  /** Whether the test calls the system on it, or is called. */
  readonly side: "caller" | "called"
  readonly callId?: string
}

/** A SIP message as it crossed the wire. */
export interface Message {
  readonly leg: string
  /** `sent` by the test's party of the leg, or `received` by it. */
  readonly direction: "sent" | "received"
  /** Seconds from the start of the case. */
  readonly at: number
  /** The method of a request; of a response, that of its CSeq. */
  readonly method: string
  /** The Request-URI, of a request. */
  readonly uri?: string
  /** Of a response. */
  readonly status?: number
  readonly reason?: string
  readonly headerNames: ReadonlyArray<string>
  /** The first value of a header, its name in any case or in its compact form. */
  header(name: string): string | undefined
  headers(name: string): ReadonlyArray<string>
  readonly body: string
  /** The session description, that of a multipart body too. */
  readonly sdp?: string
  /** The whole message as text. */
  readonly raw: string
}

export interface Heard {
  /** The leg that heard. */
  readonly listener: string
  /** The leg whose audio it was. */
  readonly speaker: string
  /** Seconds from the start of the case. */
  readonly from: number
  readonly to: number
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
  /** The cases of a file of the workspace, its default export. The file is read again each time. */
  load(file: string): Effect.Effect<ReadonlyArray<Case>, CaseBroken>
  /** Runs cases on a lane and gives a result for each: a case that fails is a result, not an error. The lane's system stays up for the next run, until `stop` of `lane:<id>`, another run that needs it, or a long idle time. Runs on different lanes go side by side, runs on one lane one after the other. When its call is stopped, the result so far is `last` in `lanes()`. */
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
