/**
 * The SUT's RFC charges that one leg's party caused on the other leg, read off
 * the recording alone (`./rfc-inherit.ts`): no peer finding states the same
 * words, because what the SUT carried is an absence, or a value it mapped.
 *
 * - `unacked-reliable-provisional` on a callee leg: the SUT relayed the
 *   callee's reliable provisional to a caller who offered `100rel`, reliably
 *   and of the same status, and the caller sent no PRACK for it before the
 *   SUT answered her INVITE. A SUT that carries PRACK end to end then owes the
 *   callee none (RFC 3262 §4 binds the caller). A SUT that PRACKs each leg on
 *   its own and stops doing so is excused here too where its caller never
 *   PRACKs: that SUT's own callflow tests hold its PRACK.
 *
 * A provisional the SUT sent the caller relays the earliest callee
 * provisional of its status that reached the SUT no later, on an attempt not
 * yet ended by a final, and that no earlier caller provisional relays. Each
 * neighbour the SUT composed itself stays charged: a PRACK the caller did
 * send, a provisional relayed unreliably, an RSeq two early dialogs share
 * where one was not relayed reliably, a caller that never offered `100rel`, a
 * provisional the caller saw that relays none.
 */
import type { Bundle } from "@sip/contracts"
import { answersInvite, callerCallsOf, type Rack, type RecordedSip } from "./recorded-sip.js"

/** The earliest datagram of each `key`: a retransmission is not a second message. */
const firstOf = (sips: ReadonlyArray<RecordedSip>, key: (s: RecordedSip) => string): ReadonlyArray<RecordedSip> => {
  const seen = new Set<string>()
  return sips.filter((s) => {
    const k = key(s)
    if (seen.has(k)) return false
    seen.add(k)
    return true
  })
}

/** By a callee response, when the INVITE it answers took its first final; `Infinity` before any. */
const attemptEndOf = (sips: ReadonlyArray<RecordedSip>): (s: RecordedSip) => number => {
  const ends = new Map<string, number>()
  for (const s of sips) {
    const key = `${s.callId} ${s.cseq}`
    if (s.dir === "out" && answersInvite(s) && s.status! >= 200 && !ends.has(key)) ends.set(key, s.at)
  }
  return (s) => ends.get(`${s.callId} ${s.cseq}`) ?? Infinity
}

/** By each caller-side provisional, the callee provisional it relays (see the module doc). */
const relayed = (
  callerSide: ReadonlyArray<RecordedSip>,
  calleeSide: ReadonlyArray<RecordedSip>,
  endOf: (s: RecordedSip) => number
): ReadonlyMap<RecordedSip, RecordedSip> => {
  const taken = new Set<RecordedSip>()
  const out = new Map<RecordedSip, RecordedSip>()
  for (const shown of callerSide) {
    const source = calleeSide.find((c) =>
      !taken.has(c) && c.at <= shown.at && endOf(c) >= shown.at && c.status === shown.status
    )
    if (source === undefined) continue
    taken.add(source)
    out.set(shown, source)
  }
  return out
}

const UNACKED_DETAIL = /status (\d{3}), RSeq=(\d+), callId ([^\s,)]+), CSeq (\d+)\)/

/** A reliable provisional answering an INVITE. */
const reliableProvisional = (s: RecordedSip): boolean =>
  answersInvite(s) && s.status! < 200 && s.reliableRSeq !== undefined

/** Whether the SUT's unPRACKed reliable provisional is one the caller never PRACKed (see the module doc). */
const prackWithheldByTheCaller = (detail: string, sips: ReadonlyArray<RecordedSip>): boolean => {
  const read = UNACKED_DETAIL.exec(detail)
  if (read === null) return false
  const [status, rseq, callee, cseq] = [Number(read[1]), Number(read[2]), read[3], Number(read[4])]
  const callers = callerCallsOf(sips)
  const reliableKey = (s: RecordedSip) => `${s.callId} ${s.toTag} ${s.reliableRSeq}`
  const calleeSide = firstOf(sips.filter((s) => s.dir === "out" && !callers.has(s.callId) && reliableProvisional(s)), reliableKey)
  const took = calleeSide.filter((s) =>
    s.callId === callee && s.status === status && s.reliableRSeq === rseq && s.cseq === cseq
  )
  const callerSide = firstOf(sips.filter((s) => s.dir === "in" && callers.has(s.callId) && reliableProvisional(s)), reliableKey)
  const pairs = relayed(callerSide, calleeSide, attemptEndOf(sips))
  const shownOf = new Map([...pairs].map(([shown, source]) => [source, shown]))
  const withheld = (shown: RecordedSip | undefined): boolean => {
    if (shown === undefined) return false
    const sameInvite = (s: RecordedSip) => s.callId === shown.callId && s.cseq === shown.cseq
    const offered = sips.some((s) => s.dir === "out" && s.method === "INVITE" && sameInvite(s) && s.offers100rel)
    const answeredAt = sips.find((s) => s.dir === "in" && answersInvite(s) && sameInvite(s) && s.status! >= 200)?.at ??
      Infinity
    const names = (rack: Rack | undefined) =>
      rack === "unreadable" || (rack?.rseq === shown.reliableRSeq && rack?.cseq === shown.cseq)
    const pracked = sips.some((s) =>
      s.dir === "out" && s.method === "PRACK" && s.callId === shown.callId && s.at < answeredAt && names(s.rack)
    )
    return offered && !pracked
  }
  return took.length > 0 && took.every((s) => withheld(shownOf.get(s)))
}

/** Whether the SUT's gating `finding` is one the recording shows it carried from the other leg. */
export const carriedFromTheOtherLeg = (finding: Bundle.RfcFinding, sips: ReadonlyArray<RecordedSip>): boolean => {
  switch (finding.rule) {
    case "unacked-reliable-provisional":
      return prackWithheldByTheCaller(finding.detail, sips)
    default:
      return false
  }
}
