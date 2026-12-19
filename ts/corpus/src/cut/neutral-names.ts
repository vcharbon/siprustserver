/**
 * The NAME LINES the neutral cut writes beside its cases (`cut-contract.ts`
 * `NAMES_FILE`): per case written, where its call starts (its ingress, where
 * the cut found one) and its call key (`@sip/contracts` `call-key.ts`), the
 * Call-ID of the caller's leg; a Call-ID an earlier call of the capture
 * already keys is qualified by the time its call starts, else by its caller
 * leg's index, which no other call of the capture has, so each key names one
 * call of the capture and the same capture cut again keys each call alike.
 */
import { CallKey, type Flows } from "@sip/contracts"
import type { Cut } from "@sip/pipeline"
import type { NameLine } from "./cut-contract.js"

/** The name line of each call of `calls` that `written` holds, by case id, in the cut's order. */
export const nameLinesOf = (
  flows: Pick<Flows.FlowsDoc, "legs">,
  calls: ReadonlyArray<Cut.CutCall>,
  written: ReadonlySet<string>
): Readonly<Record<string, NameLine>> => {
  const keyed = new Set<string>()
  const lines: Record<string, NameLine> = {}
  for (const call of calls) {
    const callId = flows.legs[call.uac.leg]?.call_id
    if (callId === undefined) continue
    const key = keyed.has(callId) ? CallKey.make(callId, String(call.ingress?.at_us ?? `leg${call.uac.leg}`)) : CallKey.make(callId)
    keyed.add(callId)
    if (!written.has(call.id)) continue
    lines[call.id] = { ...(call.ingress === undefined ? {} : { start: call.ingress }), callKey: key }
  }
  return lines
}
