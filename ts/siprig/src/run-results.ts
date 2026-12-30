/** What a run on a lane came to, as a session's code reads it: each case with why it failed and its calls (`run-messages.ts`). */
import { type Cell, type CellResult, failedChecksOf } from "@sip/campaign-runner/cell"
import type * as CheckLines from "@sip/campaign-runner/check-lines"
import { storedOutcomeOf } from "@sip/campaign-runner/case-result"
import { Postcondition, Verification } from "@sip/contracts"
import type { RunRecording } from "@sip/viewer-core/recording"
import * as Effect from "effect/Effect"
import * as path from "node:path"
import { inspect } from "node:util"
import { Evidenced, evidenceOf, jsonAt } from "./run-messages.ts"
import type { CaseResult, Failure, Heard, Leg, Message, RunResult } from "./run-surface.ts"

/** The most passing cases a result names one by one. */
const NAMED = 10

/** The anchor of a check that is a finding of the RFC audit. */
const RFC = "rfc"

const stated = <K extends string>(name: K, value: string | null | undefined) =>
  value === null || value === undefined ? {} : { [name]: value } as Record<K, string>

const boundOf = (within: number): string => `the run's \`within\` of ${within} s ran out`

/** Whether `failure`, of a verdict, is a wait that the run's bound of `within` seconds ended. */
const isBound = (failure: unknown, within: number): boolean => {
  const { budget_ms, failure: kind, within_ms } = (failure ?? {}) as Readonly<Record<string, unknown>>
  const ms = kind === "expect-timed-out" ? within_ms : kind === "settle-timed-out" ? budget_ms : undefined
  return ms === Math.round(within * 1000)
}

/** Why `result` did not pass: its failed checks, what its collectors found wrong, what could not be checked; its message where none states a reason. */
const failuresOf = (result: CellResult, verdict: unknown, within: number): ReadonlyArray<Failure> => {
  const failures = (verdict as { readonly failures?: ReadonlyArray<unknown> } | null)?.failures ?? []
  const checks = failedChecksOf(result).map((check): Failure => {
    const bound = check.failure !== undefined && isBound(failures[check.failure], within) ? `; ${boundOf(within)}` : ""
    const said = check.seen?.startsWith(`${check.anchor}: `) ? check.seen.slice(check.anchor.length + 2) : check.seen
    const seen = said === null ? undefined : `${said}${bound}`
    return {
      check: check.anchor === RFC || check.field === "*" ? check.anchor : `${check.anchor} ${check.field}`,
      ...stated("expected", check.expected),
      ...stated("seen", seen),
      ...(check.anchor === RFC ? { rfc: check.field } : {})
    }
  })
  const collected = Verification.failing(result.collected ?? []).map(({ detail, message, name }): Failure => ({
    check: name,
    ...stated("expected", detail?.expected),
    ...stated("seen", detail?.seen ?? message)
  }))
  const unchecked = [...(result.answered ?? []), ...(result.collected ?? [])]
    .filter((line) => line.answer === "not-checkable" && Verification.decides(line))
    .map(({ message, name }): Failure => ({ check: name, seen: `not checkable: ${message ?? "no reason stated"}` }))
  const found = [...checks, ...collected, ...unchecked]
  return found.length > 0 ? found : [{ check: "run", seen: result.message.trim() }]
}

/** The line a stopped cell's process states its end by. */
const STOPPED = /^stopped: /m
const STILL_OPEN = /; still open: (.*)$/m

const statusOf = (own: CheckLines.Own, result: CellResult): CaseResult["status"] =>
  result.status === "error" && STOPPED.test(result.message) ? "stopped" : storedOutcomeOf(own, result)

const failureText = ({ check, expected, rfc, seen }: Failure): string =>
  [
    rfc === undefined ? check : `${check} ${rfc}`,
    [expected === undefined ? undefined : `expected ${expected}`, seen === undefined ? undefined : `seen ${seen}`]
      .filter((part) => part !== undefined).join(", ")
  ].filter((part) => part !== "").join(": ")

/** One case of a run; its calls are parsed when the code asks. */
export class CaseRun implements CaseResult {
  readonly case: string
  readonly #calls: Evidenced

  constructor(
    id: string,
    readonly status: CaseResult["status"],
    readonly failures: ReadonlyArray<Failure>,
    readonly leftOpen: ReadonlyArray<string>,
    readonly bundle: string,
    calls: Evidenced
  ) {
    this.case = id
    this.#calls = calls
  }

  get recording(): RunRecording {
    return this.#calls.recording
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

  ladder(): string {
    return this.#calls.ladder()
  }

  /** Its status and first reason, on one line. */
  get line(): string {
    const [first] = this.failures
    const more = this.failures.length > 1 ? ` (${this.failures.length - 1} more)` : ""
    const open = this.leftOpen.length > 0 ? `; still open: ${this.leftOpen.join(", ")}` : ""
    return `${this.status} ${this.case}${first === undefined ? "" : `: ${failureText(first).split("\n")[0]}${more}`}${open}`
  }

  [inspect.custom](): string {
    const reasons = this.failures.map((failure) => `  ${failureText(failure)}`)
    const open = this.leftOpen.map((leg) => `  still open: ${leg}`)
    const calls = `  legs ${this.legs.map(({ id }) => id).join(", ") || "none"}, ${this.messages.length} messages: \`ladder()\` draws them. ${this.bundle}`
    return [`${this.status} ${this.case}`, ...reasons, ...open, calls].join("\n")
  }
}

/** The result of one run. */
export class LaneRun implements RunResult {
  readonly passed: number
  readonly failed: number
  declare readonly openBefore?: number

  constructor(
    readonly lane: string,
    readonly within: number,
    readonly results: ReadonlyArray<CaseRun>,
    openBefore: number | undefined,
    readonly notes: ReadonlyArray<string>
  ) {
    this.passed = results.filter(({ status }) => status === "pass").length
    this.failed = results.length - this.passed
    if (openBefore !== undefined) this.openBefore = openBefore
  }

  [inspect.custom](): string {
    const folded = this.passed > NAMED
    const lines = this.results.filter(({ status }) => !folded || status !== "pass").map(({ line }) => `  ${line}`)
    const held = this.openBefore === undefined || this.openBefore === 0 ? [] : [`  the system held ${this.openBefore} call(s) before the first case`]
    return [
      `${this.lane}: ${this.passed} passed, ${this.failed} failed`,
      ...lines,
      ...(folded ? [`  pass ${this.passed} cases`] : []),
      ...held,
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

/** `result`, of a run whose waits are bounded by `within` seconds, with what its bundle holds. */
export const caseRunOf = Effect.fn("RunResults.caseRunOf")(function*(own: CheckLines.Own, result: CellResult, bundle: string, within: number) {
  const status = statusOf(own, result)
  const { cell } = result
  const verdict = status === "pass" ? null : yield* jsonAt(path.join(bundle, "verdict.json"))
  const failures = status === "pass" || status === "stopped" ? [] : failuresOf(result, verdict, within)
  const leftOpen = STILL_OPEN.exec(result.message)?.[1]?.split("; ") ?? []
  return new CaseRun(cell.id, status, failures, leftOpen, bundle, new Evidenced(yield* evidenceOf(result.bundle), cell.id))
})

/** `cell`, which a stop kept from its first call. */
export const notStarted = (cell: Cell, bundle: string): CaseRun =>
  new CaseRun(cell.id, "stopped", [], [], bundle, new Evidenced({ recording: {}, pivot: null, media: null }, cell.id))

export * as RunResults from "./run-results.ts"
