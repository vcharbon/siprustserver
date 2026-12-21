/**
 * The case-document-tier refusal of a BYE the callee sends on an early dialog.
 *
 * RFC 3261 §15: the caller may send a BYE on an early dialog, the callee MUST
 * NOT. A leg's party is the callee where the system sent it the leg's opening
 * INVITE; a BYE that party sends before any 2xx it answered an INVITE with
 * rides an early dialog, and the system under test may refuse it.
 */
import type { StepEntry } from "./document-facts.js"
import type { DocumentRule } from "./document-rules.js"
import type { Finding } from "./refusal-rule.js"
import { valueOf } from "./leg-facts.js"

/** The reason token a document stating such a BYE is refused by. */
export const CALLEE_BYE_ON_EARLY_DIALOG = "source-callee-bye-on-early-dialog"

/** Whether the party sent `e`: a 2xx answering an INVITE. */
const answers = (e: StepEntry): boolean =>
  !e.bySystem && e.method === "INVITE" && e.status !== undefined && e.status >= 200 && e.status < 300

/** Whether the party sent `e`: a BYE request. */
const sendsBye = (e: StepEntry): boolean => !e.bySystem && e.method === "BYE" && e.status === undefined

/** The one-line finding, for stderr and the refusal record. */
export const earlyByeLine = (capture: string, caseId: string, charged: ReadonlyArray<StepEntry>): string =>
  `${capture}: case '${caseId}' EXCLUDED ${CALLEE_BYE_ON_EARLY_DIALOG} — ` +
  charged
    .map(({ step }) => {
      const where = step.observed === undefined ? "" : ` (capture leg ${step.observed.leg} msg ${step.observed.msg})`
      return `leg ${step.leg} step ${step.id}${where} sends a BYE before any 2xx it answered the INVITE with`
    })
    .join("; ")

/** The rule, read off the document's legs. */
export const CALLEE_BYE_ON_EARLY_DIALOG_RULE: DocumentRule = {
  id: CALLEE_BYE_ON_EARLY_DIALOG,
  subject: "source",
  disposition: "refuses",
  why: "the callee sends a BYE on an early dialog, which it MUST NOT (RFC 3261 §15)",
  refuses: (input): Finding | undefined => {
    const charged = [...input.document.legs.values()].flatMap((leg) => {
      if (valueOf(leg.invite)?.bySystem !== true) return []
      const answer = leg.entries.find(answers)
      return leg.entries.filter((e) => sendsBye(e) && (answer === undefined || e.index < answer.index))
    })
    return charged.length === 0 ? undefined : { line: earlyByeLine(input.capture, input.caseId, charged) }
  }
}
