/** What a run on a lane came to, as a session's code reads it: each case with why it failed and its calls (`run-messages.ts`). */
import type { Cell, CellResult } from "@sip/campaign-runner/cell"
import type * as CheckLines from "@sip/campaign-runner/check-lines"
import { caseResultOf, storedOutcomeOf } from "@sip/campaign-runner/case-result"
import { Postcondition, Verification } from "@sip/contracts"
import { jsonAt } from "@sip/corpus/report/recorded-call"
import type { RunRecording } from "@sip/viewer-core/recording"
import * as Effect from "effect/Effect"
import * as path from "node:path"
import { inspect } from "node:util"
import { Evidenced, evidenceOf, NONE } from "./run-messages.ts"
import { type Read, type Reasoned, reasonsOf, unansweredClaimsOf } from "./run-reasons.ts"
import type { Stamps } from "./run-reach.ts"
import type { CaseResult, Failure, Heard, Leg, ListenerAudio, Message, RunResult } from "./run-surface.ts"

/** The most passing cases a result names one by one. */
const NAMED = 10

/** The line a stopped cell's process states its end by. */
const STOPPED = /^stopped: /m
const STILL_OPEN = /; still open: (.*)$/m

/** Whether a case that ended with `message` was stopped. */
export const isStopped = (message: string): boolean => STOPPED.test(message)

/** The status of `result`; a case with a claim that nothing checked is no pass. */
const statusOf = (own: CheckLines.Own, result: CellResult): CaseResult["status"] => {
  if (result.status === "error" && isStopped(result.message)) return "stopped"
  const outcome = storedOutcomeOf(own, result)
  return outcome === "pass" && unansweredClaimsOf(result).length > 0 ? "skipped" : outcome
}

/** `failure` as a text, its lines as they are. */
export const failureText = ({ check, expected, rfc, seen }: Failure): string => {
  const what = rfc === undefined ? check : `${check} ${rfc}`
  const how = [...(expected === undefined ? [] : [`expected ${expected}`]), ...(seen === undefined ? [] : [expected === undefined ? seen : `seen ${seen}`])]
  return how.length === 0 ? what : `${what}: ${how.join(", ")}`
}

/** The names of the lines of `lines` that a check decided, passed or failed. */
const checkedIn = (lines: ReadonlyArray<Verification.Verification>): ReadonlyArray<string> => [
  ...new Set(lines.filter((line) => Verification.decides(line) && (line.answer === "pass" || line.answer === "fail")).map(({ name }) => name))
]

/** The most characters of a reason on the line of its case. */
const LINE = 300

const onOneLine = (text: string): string => {
  const line = text.replace(/\s*\n\s*/g, " ")
  return line.length > LINE ? `${line.slice(0, LINE)}...` : line
}

const CODE_PASSED = `${Verification.CASE_CHECK} passed`

/** One case of a run; its calls are parsed when the code asks. */
export class CaseRun implements CaseResult {
  readonly case: string
  /** The directory of its run. */
  readonly directory: string
  readonly #calls: Evidenced

  constructor(
    id: string,
    readonly status: CaseResult["status"],
    readonly failures: ReadonlyArray<Failure>,
    readonly leftOpen: ReadonlyArray<string>,
    readonly bundle: string,
    calls: Evidenced,
    /** The lane it ran on. */
    readonly lane: string,
    readonly checked: ReadonlyArray<string> = []
  ) {
    this.case = id
    this.directory = path.dirname(path.dirname(bundle))
    this.#calls = calls
  }

  get recording(): RunRecording {
    return this.#calls.recording
  }

  /** The headers the rig stamped to reach the lane. */
  get stamps(): Stamps {
    return this.#calls.stamps
  }

  get legs(): ReadonlyArray<Leg> {
    return this.#calls.legs
  }

  get messages(): ReadonlyArray<Message> {
    return this.#calls.messages
  }

  get heard(): ReadonlyArray<Heard> {
    return this.#calls.heard
  }

  get audio(): ReadonlyArray<ListenerAudio> {
    return this.#calls.audio
  }

  ladder(): string {
    return this.#calls.ladder()
  }

  /** Whether it passed, its case's own code too. */
  get isPassedByCode(): boolean {
    return this.status === "pass" && this.checked.includes(Verification.CASE_CHECK)
  }

  /** Its status and first reason, on one line; of a pass, that the check in code passed. */
  get line(): string {
    const [first] = this.failures
    const more = this.failures.length > 1 ? ` (${this.failures.length - 1} more)` : ""
    const open = this.leftOpen.length > 0 ? `; still open: ${this.leftOpen.join(", ")}` : ""
    const byCode = this.isPassedByCode ? `: ${CODE_PASSED}` : ""
    return `${this.status} ${this.case}${byCode}${first === undefined ? "" : `: ${onOneLine(failureText(first))}${more}`}${open}`
  }

  [inspect.custom](): string {
    const reasons = this.failures.map((failure) => `  ${failureText(failure)}`)
    const open = this.leftOpen.map((leg) => `  still open: ${leg}`)
    const calls = `  legs ${this.legs.map(({ id }) => id).join(", ") || "none"}, ${this.messages.length} messages: \`ladder()\` draws them. ${this.bundle}`
    const byCode = this.isPassedByCode ? [`  ${CODE_PASSED}`] : []
    const lacks = this.audio.flatMap(({ file, lacks, listener }) => lacks.map((why) => `  ${file === undefined ? `no audio file of ${listener}` : `the audio file of ${listener} lacks`}: ${why}`))
    return [`${this.status} ${this.case}`, ...byCode, ...reasons, ...open, ...lacks, calls].join("\n")
  }
}

/** The result of one run. */
export class LaneRun implements RunResult {
  readonly passed: number
  readonly failed: number
  readonly skipped: number
  readonly stopped: number
  declare readonly openBefore?: number
  declare readonly within?: number

  constructor(
    readonly lane: string,
    within: number | undefined,
    readonly results: ReadonlyArray<CaseRun>,
    openBefore: number | undefined,
    readonly notes: ReadonlyArray<string>
  ) {
    const count = (...among: ReadonlyArray<CaseResult["status"]>) => results.filter(({ status }) => among.includes(status)).length
    this.passed = count("pass")
    this.failed = count("failure", "error")
    this.skipped = count("skipped")
    this.stopped = count("stopped")
    if (openBefore !== undefined) this.openBefore = openBefore
    if (within !== undefined) this.within = within
  }

  [inspect.custom](): string {
    const folded = this.passed > NAMED
    const lines = this.results.filter(({ status }) => !folded || status !== "pass").map(({ line }) => `  ${line}`)
    const byCode = this.results.filter(({ isPassedByCode }) => isPassedByCode).length
    const others = [[this.skipped, "skipped"], [this.stopped, "stopped"]] as const
    const counts = [`${this.passed} passed`, `${this.failed} failed`, ...others.filter(([n]) => n > 0).map(([n, how]) => `${n} ${how}`)]
    return [
      `${this.lane}: ${counts.join(", ")}`,
      ...lines,
      ...(folded ? [`  pass ${this.passed} cases${byCode > 0 ? `, ${CODE_PASSED} in ${byCode}` : ""}`] : []),
      ...this.notes.map((note) => `  note: ${note}`)
    ].join("\n")
  }
}

/**
 * `result` of a case that claims nothing of its call records: that nobody
 * could check them says nothing of it.
 */
export const recordsUnclaimed = <C extends Cell>(result: CellResult<C>): CellResult<C> =>
  result.collected === undefined
    ? result
    : { ...result, collected: result.collected.filter(({ answer, name }) => name !== Postcondition.CALL_RECORDS || answer !== "not-checkable") }

/** `result` on the lane `lane`, of a run whose waits are bounded by `within` seconds, with what its bundle holds; `unanswered` tells why nothing on its lane answers a claim. */
export const caseRunOf = (own: CheckLines.Own, lane: string, result: CellResult, bundle: string, read: Pick<Read, "within" | "unanswered">) =>
  readOf(lane, result.cell.id, statusOf(own, result), result, caseResultOf(own, result).verifications ?? [], bundle, read)

/** The case `id` of the lane `lane`, which ended `status` with `result` and its lines `lines`, with what its bundle holds. */
export const readOf = Effect.fn("RunResults.readOf")(function*(
  lane: string,
  id: string,
  status: CaseResult["status"],
  result: Reasoned & Pick<CellResult, "bundle">,
  lines: ReadonlyArray<Verification.Verification>,
  bundle: string,
  { unanswered, within }: Pick<Read, "within" | "unanswered">
) {
  const verdict = status === "pass" ? null : yield* jsonAt(path.join(bundle, "verdict.json"))
  const evidence = yield* evidenceOf(result.bundle)
  const failures = status === "pass" || status === "stopped" ? [] : reasonsOf(result, { document: evidence.pivot, verdict, within, unanswered })
  const leftOpen = STILL_OPEN.exec(result.message)?.[1]?.split("; ") ?? []
  return new CaseRun(id, status, failures, leftOpen, bundle, new Evidenced(evidence, id), lane, checkedIn(lines))
})

/** `cell` of the lane `lane`, which a stop kept from its first call. */
export const notStarted = (lane: string, cell: Cell, bundle: string): CaseRun =>
  new CaseRun(cell.id, "stopped", [], [], bundle, new Evidenced(NONE, cell.id), lane)

export * as RunResults from "./run-results.ts"
