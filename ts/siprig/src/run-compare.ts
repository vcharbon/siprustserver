/**
 * Two results side by side. The messages of each leg are aligned in their
 * order (`@sip/viewer-core` `align.ts`), then compared without what is made
 * for each call: addresses, tags, identifiers, sequence numbers and routes.
 */
import * as HeaderName from "@sip/contracts/header-name"
import { compareLayouts } from "@sip/viewer-core/compare"
import { buildRecordingLayout, recordedEventId } from "@sip/viewer-core/recording"
import { inspect } from "node:util"
import { titleOf } from "./run-messages.ts"
import { CaseRun } from "./run-results.ts"
import type { CaseComparison, CaseResult, Difference, Message, MessageComparison, RunComparison, RunResult } from "./run-surface.ts"

/** The headers whose values are made for each call or by each hop; their presence alone is compared. */
const PER_CALL = new Set(["via", "call-id", "cseq", "contact", "route", "record-route", "date", "content-length", "rack", "rseq", "session-id"])

/** The header a lane's dial names the called party's own address with. */
const DIAL = "x-api-call"

const ADDRESS = /(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:]+\])(?::\d+)?/g
const TAG = /;\s*tag=[^;,\s>]+/gi

const settled = (value: string): string => value.replace(TAG, "").replace(ADDRESS, "<address>").trim()

const differing = (field: string, a: string | undefined, b: string | undefined): ReadonlyArray<Difference> =>
  a === b ? [] : [{ field, ...(a === undefined ? {} : { a }), ...(b === undefined ? {} : { b }) }]

const headersOf = (message: Message): ReadonlyMap<string, string> =>
  new Map(message.headerNames.filter((name) => HeaderName.canonical(name) !== DIAL).map((name) => {
    const canonical = HeaderName.canonical(name)
    return [canonical, PER_CALL.has(canonical) ? "present" : message.headers(name).map(settled).join(", ")]
  }))

/** The media lines and the attributes of a session description, its ports left out. */
const mediaOf = (message: Message): string | undefined =>
  message.sdp?.split(/\r?\n/).filter((line) => /^[ma]=/.test(line))
    .map((line) => settled(line.replace(/^(m=\w+) \d+/, "$1 <port>").replace(/^(a=rtcp:)\d+/, "$1<port>")))
    .join("\n")

const differencesOf = (a: Message, b: Message): ReadonlyArray<Difference> => {
  const [left, right] = [headersOf(a), headersOf(b)]
  return [
    ...differing("reason", a.reason, b.reason),
    ...[...new Set([...left.keys(), ...right.keys()])].flatMap((name) => differing(name, left.get(name), right.get(name))),
    ...differing("sdp", mediaOf(a), mediaOf(b))
  ]
}

const shownOf = ({ a, b, field }: Difference): string => `${field} ${JSON.stringify(a)} | ${JSON.stringify(b)}`

/** The most messages a comparison shows of a case. */
const SHOWN = 12

class ComparedCase implements CaseComparison {
  readonly case: string
  readonly same: boolean

  constructor(
    id: string,
    readonly a: CaseComparison["a"],
    readonly b: CaseComparison["b"],
    readonly messages: ReadonlyArray<MessageComparison>
  ) {
    this.case = id
    this.same = a === b && messages.length === 0
  }

  [inspect.custom](): string {
    const lines = this.messages.map(({ differences, leg, message, only }) =>
      only === undefined ? `  ${leg} ${message}: ${differences.map(shownOf).join("; ")}` : `  ${leg} ${message}: in ${only} alone`
    )
    const rest = lines.length > SHOWN ? [`  and ${lines.length - SHOWN} more in \`messages\``] : []
    return [`${this.same ? "same" : "different"} ${this.case}: a ${this.a}, b ${this.b}`, ...lines.slice(0, SHOWN), ...rest].join("\n")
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

const casesCompared = (a: CaseRun, b: CaseRun): ComparedCase => {
  const [left, right] = [byEvent(a), byEvent(b)]
  const messages = compareLayouts(layoutOf(a), layoutOf(b)).rows.flatMap((row): ReadonlyArray<MessageComparison> => {
    const ofA = row.scenarioEventId === undefined ? undefined : left.get(row.scenarioEventId)
    const ofB = row.recordingEventId === undefined ? undefined : right.get(row.recordingEventId)
    if (ofA !== undefined && ofB !== undefined) {
      const differences = differencesOf(ofA, ofB)
      return differences.length === 0 ? [] : [{ leg: row.leg, message: titleOf(ofA), differences }]
    }
    const alone = ofA ?? ofB
    return alone === undefined ? [] : [{ leg: row.leg, message: titleOf(alone), only: ofA === undefined ? "b" : "a", differences: [] }]
  })
  return new ComparedCase(a.case, a.status, b.status, messages)
}

const casesOf = (result: RunResult): ReadonlyMap<string, CaseRun> => new Map(result.results.map((one) => [one.case, one as CaseRun]))

const runsCompared = (a: RunResult, b: RunResult): ComparedRuns => {
  const [left, right] = [casesOf(a), casesOf(b)]
  return new ComparedRuns(a.lane, b.lane, [...new Set([...left.keys(), ...right.keys()])].map((id) => {
    const [ofA, ofB] = [left.get(id), right.get(id)]
    return ofA !== undefined && ofB !== undefined
      ? casesCompared(ofA, ofB)
      : new ComparedCase(id, ofA?.status ?? "absent", ofB?.status ?? "absent", [])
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
