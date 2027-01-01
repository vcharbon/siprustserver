/**
 * `@sip/basic-case`: the minimal case form (ADR-0060 appendix §14).
 * `defineBasicCase` states one call between two plain SIP addresses through
 * the system under test, in one of two shapes, `basic_call` and
 * `invite_reject`, and compiles it to the cell a case source yields
 * (`@sip/rig` `CaseSource`). A call no shape plays is written on the step
 * builder (`CallFlow`) and made a cell by `defineFlow`, the parties,
 * endpoints and session descriptions the form's. A message the stack would
 * not write is a `send` with `lines` or `omit`, or a `sendRaw` of what the
 * `sip` template writes. What no expectation of a step can say is a check in
 * code over the finished call: `export const checks: Checks` beside the cells.
 */
export type { CallView, CaseCheck, Checks, Heard, Leg, ListenerAudio, Message } from "@sip/rig/call-view"
/** The cell of a case: what `defineBasicCase` and `defineFlow` give and a case source exports. */
export type { CompiledCell as Case } from "@sip/rig/compiled-cell"
export { Address, BasicCase, DEFAULT_REJECT, type Ender, FinalCheck, idOf, REJECTS, Refused, type RejectStatus } from "./case.js"
export { type Call, callDocumentOf, type CellFacts, compile, defineBasicCase, defineFlow, documentOf } from "./compile.js"
export { CallFlow, type RawMsg, type SendOptions, type StatedLines } from "./flow.js"
export { ANSWER, OFFER, RESOURCES, REWRITE } from "./media.js"
export { bytes, type LegVariables, type OwnVariables, type RawVariables, sip, type StepVariables, Variable } from "./raw.js"
