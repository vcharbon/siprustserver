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
 * - `tag-consistency` on a caller leg: the SUT's failure final carries the tag
 *   it mapped from the tag of the callee's failure final, one to one, as a
 *   forking proxy forwards a final under its own branch's tag (RFC 3261
 *   §16.7); a non-2xx final ends every early dialog. A 2xx stays charged.
 *
 * A response the SUT sent the caller relays the earliest callee response of
 * its class (a provisional's status; a final's success or failure) that
 * reached the SUT no later and that no earlier caller response relays. Each
 * neighbour the SUT composed itself stays charged: a PRACK the caller did
 * send, a provisional relayed unreliably, a caller that never offered
 * `100rel`, a final tag no callee final explains or that a callee tag already
 * shown under another tag maps to.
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

/** By each caller-side response, the callee response it relays (see the module doc). */
const relayed = (
  callerSide: ReadonlyArray<RecordedSip>,
  calleeSide: ReadonlyArray<RecordedSip>,
  classOf: (s: RecordedSip) => string
): ReadonlyMap<RecordedSip, RecordedSip> => {
  const taken = new Set<RecordedSip>()
  const out = new Map<RecordedSip, RecordedSip>()
  for (const shown of callerSide) {
    const source = calleeSide.find((c) => !taken.has(c) && c.at <= shown.at && classOf(c) === classOf(shown))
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
  const took = calleeSide.find((s) =>
    s.callId === callee && s.status === status && s.reliableRSeq === rseq && s.cseq === cseq
  )
  if (took === undefined) return false
  const callerSide = firstOf(sips.filter((s) => s.dir === "in" && callers.has(s.callId) && reliableProvisional(s)), reliableKey)
  const shown = [...relayed(callerSide, calleeSide, (s) => String(s.status))].find(([, source]) => source === took)?.[0]
  if (shown === undefined) return false
  const sameInvite = (s: RecordedSip) => s.callId === shown.callId && s.cseq === shown.cseq
  const offered = sips.some((s) => s.dir === "out" && s.method === "INVITE" && sameInvite(s) && s.offers100rel)
  const answeredAt = sips.find((s) => s.dir === "in" && answersInvite(s) && sameInvite(s) && s.status! >= 200)?.at ?? Infinity
  const names = (rack: Rack | undefined) =>
    rack === "unreadable" || (rack?.rseq === shown.reliableRSeq && rack?.cseq === shown.cseq)
  const pracked = sips.some((s) =>
    s.dir === "out" && s.method === "PRACK" && s.callId === shown.callId && s.at < answeredAt && names(s.rack)
  )
  return offered && !pracked
}

const TAG_DETAIL = /To-tag mismatch on (\d{3}) \(branch ([^)\s]+)\):.* but the final carries "([^"]*)"/

/** A response's class as relaying reads it: a provisional's status, a final's success or failure. */
const answerClassOf = (s: RecordedSip): string =>
  s.status! < 200 ? String(s.status) : s.status! < 300 ? "2xx" : "failure"

/** Whether the SUT's failure final carries the tag mapped one to one from the callee's final (see the module doc). */
const finalTagMirrored = (detail: string, sips: ReadonlyArray<RecordedSip>): boolean => {
  const read = TAG_DETAIL.exec(detail)
  if (read === null) return false
  const [status, branch, tag] = [Number(read[1]), read[2], read[3]]
  if (status < 300) return false
  const callers = callerCallsOf(sips)
  const final = sips.find((s) =>
    s.dir === "in" && callers.has(s.callId) && answersInvite(s) && s.status === status && s.branch === branch &&
    s.toTag === tag
  )
  if (final === undefined) return false
  const tagged = (s: RecordedSip) => answersInvite(s) && s.status! > 100 && s.toTag !== undefined && s.at <= final.at
  const callerSide = firstOf(
    sips.filter((s) => s.dir === "in" && s.callId === final.callId && s.cseq === final.cseq && tagged(s)),
    (s) => `${s.toTag} ${s.status}`
  )
  const calleeSide = firstOf(
    sips.filter((s) => s.dir === "out" && !callers.has(s.callId) && tagged(s)),
    (s) => `${s.callId} ${s.toTag} ${s.status}`
  )
  const pairs = relayed(callerSide, calleeSide, answerClassOf)
  const source = pairs.get(final)
  if (source === undefined) return false
  const dialogOf = (s: RecordedSip) => `${s.callId} ${s.toTag}`
  return callerSide.every((s) => {
    const from = pairs.get(s)
    const mirrors = s.toTag === tag
    return from === undefined ? !mirrors : mirrors === (dialogOf(from) === dialogOf(source))
  })
}

/** Whether the SUT's gating `finding` is one the recording shows it carried from the other leg. */
export const carriedFromTheOtherLeg = (finding: Bundle.RfcFinding, sips: ReadonlyArray<RecordedSip>): boolean => {
  switch (finding.rule) {
    case "unacked-reliable-provisional":
      return prackWithheldByTheCaller(finding.detail, sips)
    case "tag-consistency":
      return finalTagMirrored(finding.detail, sips)
    default:
      return false
  }
}
