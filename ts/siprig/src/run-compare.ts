/**
 * Two results side by side. The messages of each leg are aligned in their
 * order (`@sip/viewer-core` `align.ts`), then compared whole but for what
 * `run-mask.ts` masks and, between two lanes, what the rig wrote to reach
 * each (`run-reach.ts`); so are the reasons of the two.
 */
import { titleOf } from "@sip/corpus/report/recorded-call"
import { compareLayouts } from "@sip/viewer-core/compare"
import { buildRecordingLayout, recordedEventId } from "@sip/viewer-core/recording"
import { inspect } from "node:util"
import { maskedOf, textMaskOf } from "./run-mask.ts"
import { dialledUsersOf, urisReached } from "./run-reach.ts"
import { CaseRun, failureText } from "./run-results.ts"
import type { CaseComparison, CaseResult, Difference, FailureComparison, Message, MessageComparison, RunComparison, RunResult } from "./run-surface.ts"

/** The lines of `text` and of `other` between those they begin and end with alike. */
const linesApart = (text: string, other: string): readonly [string, string] => {
  const [left, right] = [text.split("\n"), other.split("\n")]
  const shorter = Math.min(left.length, right.length)
  let head = 0
  while (head < shorter && left[head] === right[head]) head += 1
  let tail = 0
  while (tail < shorter - head && left.at(-1 - tail) === right.at(-1 - tail)) tail += 1
  return [left.slice(head, left.length - tail).join("\n"), right.slice(head, right.length - tail).join("\n")]
}

const differing = (field: string, a: string | undefined, b: string | undefined): Difference => {
  if (a === undefined || b === undefined) return { field, ...(a === undefined ? {} : { a }), ...(b === undefined ? {} : { b }) }
  const [left, right] = linesApart(a, b)
  if (left === right) return { field, a, b }
  return { field, ...(left === "" && a !== "" ? {} : { a: left }), ...(right === "" && b !== "" ? {} : { b: right }) }
}

const differencesOf = (left: ReadonlyMap<string, string>, right: ReadonlyMap<string, string>): ReadonlyArray<Difference> =>
  [...new Set([...left.keys(), ...right.keys()])]
    .filter((field) => left.get(field) !== right.get(field))
    .map((field) => differing(field, left.get(field), right.get(field)))

const valueShown = (value: string | undefined): string => (value === undefined ? "none" : JSON.stringify(value))

const shownOf = ({ a, b, field }: Difference): string => `${field} ${valueShown(a)} | ${valueShown(b)}`

/** The most messages a comparison shows of a case. */
const SHOWN = 12

class ComparedCase implements CaseComparison {
  readonly case: string
  readonly same: boolean

  constructor(
    id: string,
    readonly a: CaseComparison["a"],
    readonly b: CaseComparison["b"],
    readonly failures: ReadonlyArray<FailureComparison>,
    readonly messages: ReadonlyArray<MessageComparison>
  ) {
    this.case = id
    this.same = a === b && failures.length === 0 && messages.length === 0
  }

  [inspect.custom](): string {
    const reasons = this.failures.map(({ failure, only }) => `  reason in ${only} alone: ${failureText(failure)}`)
    const lines = this.messages.map(({ differences, leg, message, only }) =>
      only === undefined ? `  ${leg} ${message}: ${differences.map(shownOf).join("; ")}` : `  ${leg} ${message}: in ${only} alone`
    )
    const rest = lines.length > SHOWN ? [`  and ${lines.length - SHOWN} more in \`messages\``] : []
    return [`${this.same ? "same" : "different"} ${this.case}: a ${this.a}, b ${this.b}`, ...reasons, ...lines.slice(0, SHOWN), ...rest].join("\n")
  }
}

class ComparedRuns implements RunComparison {
  readonly same: boolean

  constructor(readonly a: string, readonly b: string, readonly cases: ReadonlyArray<ComparedCase>) {
    this.same = cases.every((one) => one.same)
  }

  [inspect.custom](): string {
    const different = this.cases.filter((one) => !one.same)
    return [
      `a is ${this.a}, b is ${this.b}: ${this.cases.length - different.length} case(s) the same, ${different.length} different`,
      ...different.map((one) => inspect(one))
    ].join("\n")
  }
}

/** The recorded messages of `result` by the identifiers its layout names them by. */
const byEvent = (result: CaseRun): ReadonlyMap<string, Message> =>
  new Map(result.recording.messages.map((message, at) => [recordedEventId(message), result.messages[at]!]))

const layoutOf = (result: CaseRun) => buildRecordingLayout(result.recording)

const maskOf = (result: CaseRun) => textMaskOf(result.recording.messages.flatMap(({ callId }) => callId ?? []))

/** The reasons that one of `a` and `b` alone has, a reason of several times counted as many. */
const reasonsApart = (a: CaseRun, b: CaseRun): ReadonlyArray<FailureComparison> => {
  const masked = (result: CaseRun) => result.failures.map((failure) => ({ failure, text: maskOf(result)(failureText(failure).replaceAll(result.directory, "<run>")) }))
  const [left, right] = [masked(a), masked(b)]
  const inA = left.filter(({ text }) => {
    const at = right.findIndex((one) => one.text === text)
    if (at >= 0) right.splice(at, 1)
    return at < 0
  })
  return [...inA.map(({ failure }) => ({ only: "a" as const, failure })), ...right.map(({ failure }) => ({ only: "b" as const, failure }))]
}

const casesCompared = (a: CaseRun, b: CaseRun): ComparedCase => {
  const [left, right] = [byEvent(a), byEvent(b)]
  const [maskA, maskB] = [maskOf(a), maskOf(b)]
  const across = a.lane !== b.lane
  const [dialledA, dialledB] = [dialledUsersOf(a.messages), dialledUsersOf(b.messages)]
  const messages = compareLayouts(layoutOf(a), layoutOf(b)).rows.flatMap((row): ReadonlyArray<MessageComparison> => {
    const ofA = row.scenarioEventId === undefined ? undefined : left.get(row.scenarioEventId)
    const ofB = row.recordingEventId === undefined ? undefined : right.get(row.recordingEventId)
    if (ofA !== undefined && ofB !== undefined) {
      const [uriA, uriB] = across
        ? urisReached({ message: ofA, stamps: a.stamps, dialled: dialledA }, { message: ofB, stamps: b.stamps, dialled: dialledB })
        : [ofA.uri, ofB.uri]
      const differences = differencesOf(
        maskedOf(ofA, uriA, maskA, a.stamps, across ? b.stamps : undefined),
        maskedOf(ofB, uriB, maskB, b.stamps, across ? a.stamps : undefined)
      )
      return differences.length === 0 ? [] : [{ leg: row.leg, message: titleOf(ofA), differences }]
    }
    const alone = ofA ?? ofB
    return alone === undefined ? [] : [{ leg: row.leg, message: titleOf(alone), only: ofA === undefined ? "b" : "a", differences: [] }]
  })
  return new ComparedCase(a.case, a.status, b.status, reasonsApart(a, b), messages)
}

const casesOf = (result: RunResult): ReadonlyMap<string, CaseRun> => new Map(result.results.map((one) => [one.case, one as CaseRun]))

const runsCompared = (a: RunResult, b: RunResult): ComparedRuns => {
  const [left, right] = [casesOf(a), casesOf(b)]
  return new ComparedRuns(a.lane, b.lane, [...new Set([...left.keys(), ...right.keys()])].map((id) => {
    const [ofA, ofB] = [left.get(id), right.get(id)]
    return ofA !== undefined && ofB !== undefined
      ? casesCompared(ofA, ofB)
      : new ComparedCase(id, ofA?.status ?? "absent", ofB?.status ?? "absent", [], [])
  }))
}

const isCase = (result: RunResult | CaseResult): result is CaseRun => result instanceof CaseRun

export function compare(a: RunResult, b: RunResult): RunComparison
export function compare(a: CaseResult, b: CaseResult): CaseComparison
export function compare(a: RunResult | CaseResult, b: RunResult | CaseResult): RunComparison | CaseComparison {
  if (isCase(a) && isCase(b)) return casesCompared(a, b)
  if (!isCase(a) && !isCase(b)) return runsCompared(a as RunResult, b as RunResult)
  throw new Error("compare takes two results of runs, or two of cases")
}
