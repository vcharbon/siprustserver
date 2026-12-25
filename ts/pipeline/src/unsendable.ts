/**
 * The case-document-tier refusal of a step its party's own stack refuses to
 * build, read off the document's lint report (`./document-lint.ts`).
 *
 * It covers exactly the stack refusals a document decides alone:
 * - a From or To name-addr the stack's strict reader refuses
 *   (`ref/addr-unreadable`, e.g. a host whose top label is a bare number
 *   against the RFC 3261 §25.1 hostname grammar), or one carrying the tag the
 *   stack mints (`ref/addr-tagged`);
 * - a PRACK on a leg that received no reliable provisional to acknowledge
 *   (`prack/no-reliable-provisional`, RFC 3262 §7.2; a warning to the lint,
 *   exact on a cut document, whose every expected provisional states the RSeq
 *   it carried);
 * - a stated header line the stack's freeze refuses read alone, or a stated
 *   Max-Forwards that is no hop count (`send/header-unreadable`); a
 *   single-valued header stated twice (`send/header-repeated`); a reliable
 *   provisional with no RSeq (`send/rseq-missing`); a `cseq-override` on the
 *   ACK to a non-2xx final (`send/cseq-override-on-absorbed-ack`).
 *
 * It does not cover a refusal the run decides: an accessor, a position or a
 * body resource resolved at emission, a stated line refused only beside one
 * the recipe writes, a dialog, transaction or early dialog the leg lacks when
 * the step comes. Each rule counts by its id, whatever its severity. Only a
 * `send` is charged: an expected message is never built.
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
  "prack/no-reliable-provisional",
  "send/header-unreadable",
  "send/header-repeated",
  "send/rseq-missing",
  "send/cseq-override-on-absorbed-ack"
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
 * Why the lint could not read the document `report` is of, where it could
 * not (a `schema/…` diagnostic): the document the cut assembled is not one
 * the lint reads, so its case has no answer.
 */
export const unreadOf = (report: Lint.Report): string | undefined => {
  const unread = report.diagnostics.find((d) => d.rule.startsWith("schema/"))
  return unread === undefined ? undefined : `the lint could not read the document: ${unread.rule}: ${unread.message}`
}

/** Every send of `flow` a rule of {@link UNSENDABLE_LINT_RULES} charged in `report`. */
export const unsendableSteps = (
  flow: ReadonlyArray<Flow.FlowNode>,
  report: Lint.Report
): ReadonlyArray<UnsendableStep> => {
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
    "(RFC 3261 §7.3.1, §17.1.1.3, §20.22, §25.1; RFC 3262 §3, §7.2)",
  refuses: (input): Finding | undefined => {
    if (input.lint === undefined) return undefined
    const charged = unsendableSteps(input.flow, input.lint)
    return charged.length === 0 ? undefined : { line: unsendableLine(input.capture, input.caseId, charged) }
  }
}
