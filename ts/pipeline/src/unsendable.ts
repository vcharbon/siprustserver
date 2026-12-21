/**
 * The case-document-tier refusal of a step its party's own stack refuses to
 * build, read off the document's lint report (`./document-lint.ts`).
 *
 * Three lint rules state such a step: a From or To name-addr the stack's strict
 * reader refuses (`ref/addr-unreadable`, e.g. a host whose top label is a bare
 * number against the RFC 3261 §25.1 hostname grammar), one carrying the tag
 * the stack mints (`ref/addr-tagged`), and a PRACK on a leg that received no
 * reliable provisional to acknowledge (`prack/no-reliable-provisional`, RFC
 * 3262 §7.2; a warning to the lint, exact on a cut document, whose every
 * expected provisional states the RSeq it carried). Each counts by its rule id,
 * whatever its severity. Only a `send` is charged: an expected message is never built.
 */
import { Flow, type Lint } from "@sip/contracts"
import type { DocumentRule } from "./document-rules.js"
import type { Finding } from "./refusal-rule.js"

/** The reason token a document stating such a step is refused by. */
export const STEP_UNSENDABLE = "source-step-unsendable"

/** The lint rules that state a step its party's stack cannot build. */
export const UNSENDABLE_LINT_RULES: ReadonlySet<string> = new Set([
  "ref/addr-unreadable",
  "ref/addr-tagged",
  "prack/no-reliable-provisional"
])

/** One send step a lint rule of {@link UNSENDABLE_LINT_RULES} charged. */
export interface UnsendableStep {
  readonly step: Flow.Step
  readonly rule: string
  readonly message: string
}

/** The step id a diagnostic's path keys on: `flow[id:<step>]`. */
const stepIdOf = (path: string): string | undefined => /^flow\[id:(.+)\]$/.exec(path)?.[1]

/**
 * Every send of `flow` a rule of {@link UNSENDABLE_LINT_RULES} charged in
 * `report`. A report saying the linter could not read the document is a
 * defect: the document the cut wrote is not the one the lint read.
 */
export const unsendableSteps = (
  flow: ReadonlyArray<Flow.FlowNode>,
  report: Lint.Report
): ReadonlyArray<UnsendableStep> => {
  const unread = report.diagnostics.find((d) => d.rule.startsWith("schema/"))
  if (unread !== undefined) throw new Error(`the lint could not read the document: ${unread.rule}: ${unread.message}`)
  const sends = new Map(flow.flatMap(Flow.flowNodeSteps).filter((s) => s.op === "send").map((s) => [s.id, s]))
  return report.diagnostics.flatMap((d) => {
    const step = UNSENDABLE_LINT_RULES.has(d.rule) ? sends.get(stepIdOf(d.path) ?? "") : undefined
    return step === undefined ? [] : [{ step, rule: d.rule, message: d.message }]
  })
}

/** The one-line finding, for stderr and the refusal record. */
export const unsendableLine = (capture: string, caseId: string, charged: ReadonlyArray<UnsendableStep>): string =>
  `${capture}: case '${caseId}' EXCLUDED ${STEP_UNSENDABLE} — ` +
  charged
    .map(({ step, rule, message }) => {
      const where = step.observed === undefined ? "" : ` (capture leg ${step.observed.leg} msg ${step.observed.msg})`
      return `leg ${step.leg} step ${step.id}${where} cannot be built [${rule}]: ${message}`
    })
    .join("; ")

/** The rule: it reads the document's lint report, and fires on nothing where none ran. */
export const STEP_UNSENDABLE_RULE: DocumentRule = {
  id: STEP_UNSENDABLE,
  subject: "source",
  disposition: "refuses",
  why: "a step's party cannot build it from what the capture holds: its stack's reader or precondition refuses it " +
    "(RFC 3261 §25.1, RFC 3262 §7.2)",
  refuses: (input): Finding | undefined => {
    if (input.lint === undefined) return undefined
    const charged = unsendableSteps(input.flow, input.lint)
    return charged.length === 0 ? undefined : { line: unsendableLine(input.capture, input.caseId, charged) }
  }
}
