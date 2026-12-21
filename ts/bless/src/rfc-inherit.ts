/**
 * The post-run ruling that reads an RFC charge back to the datagram the SUT
 * INHERITED it from: `rfc-violation-inherited-from-a-peer`.
 *
 * The RFC audit fires on one datagram at a time and charges whoever sent it. On
 * a B2BUA most of the wire is somebody else's message, so a captured platform's
 * own offer/answer defect reaches the far leg over the SUT's socket and is
 * charged to the SUT. The audit cannot tell the difference at the moment it
 * fires; the RUN can, because both sides of the wire are recorded — so the
 * ruling is taken here, after the fact, and the audit is left exactly as it was.
 *
 * A charge is INHERITED on three terms, all read off this run's own evidence:
 *
 * 1. the same rule fired on a datagram a DOCUMENT ACTOR emitted — the audit
 *    already wrote that finding, with `actor` naming the endpoint;
 * 2. the two findings state the same offending CONTENT, once the transaction
 *    identity the two legs necessarily differ in is erased ({@link contentOf});
 * 3. the SUT's datagram the charge names as its offending message (the
 *    finding's `offending_message`: leg and `seq`) is what an actor put on the
 *    wire first, within the SUT's own transaction — one of two arms: it carries
 *    a body BYTE FOR BYTE as an actor handed it over, but for an `o=` line the
 *    SUT re-originates on its own leg (RFC 3264 §8) and the order of the `a=`
 *    lines within one section ({@link carriesAPeersBody}), or it is a bodiless
 *    response relaying the offending message of the actor's own finding
 *    ({@link relaysAPeersResponse}). A charge that names no offending message
 *    the recording holds stays charged on both arms.
 *
 * A charge whose cause sits on the other leg with no finding of the same words
 * is inherited on the recording alone, rule by rule (`./rfc-inherit-legs.ts`):
 * an unPRACKed reliable provisional whose relay the caller never PRACKed, a
 * failure final under the tag mapped from the callee's final.
 *
 * Any other rule that fires on the SUT and nowhere on an actor stays gating, and so
 * does one whose offending content the SUT composed itself — which is what
 * keeps a relay answerable for the bodies and responses it does author. The
 * severity drops from gating to recorded; nothing is waived and no finding is
 * deleted. A scripted party's own finding is never the SUT's and never
 * inherited: the run already wrote it cancelled, unjudged or a source fault
 * (`docs/PCAP2TEST_PIVOT_V3.md` §11.1), and a source fault is carried in
 * {@link Ruling.source} as it stands.
 *
 * The document's `relays` statement clears a SUT copy first, in the run
 * (`crates/pivot-replay/src/cancellation.rs`): wherever the capture shows the reference
 * carrying the violation too, whatever bytes ours sends. A party's own statement clears
 * ours where the run shows it relayed that party's description of a description-borne
 * violation (`crates/pivot-replay/src/carried.rs`). Either finding arrives here
 * non-gating, in {@link Ruling.relayed}. This ruling answers what no document states,
 * and only on lines ours carried unchanged ({@link carriedBodyOf}): a body with any line
 * other than `o=` re-serialized or rebooked, or moved across sections, stays charged.
 */
import type { Bundle } from "@sip/contracts"
import { Wire } from "@sip/contracts"
import { type RecordedSip, recordedSipsOf } from "./recorded-sip.js"
import { carriedFromTheOtherLeg } from "./rfc-inherit-legs.js"

/** The token a cell whose charges are all a peer's own carries. */
export const RFC_INHERITED = "rfc-violation-inherited-from-a-peer"

/** What the ruling came to: the charges a peer authored, and the ones the SUT answers for. */
export interface Ruling {
  /** Gating findings the run shows the SUT only transported — recorded, no longer gating. */
  readonly inherited: ReadonlyArray<Bundle.RfcFinding>
  /** Gating findings that stand: the SUT's own, as far as this run can tell. */
  readonly charged: ReadonlyArray<Bundle.RfcFinding>
  /**
   * The SUT's findings the document's own statements cancelled as relayed from
   * another party (`caused_by`): not this ruling's to take, carried so a reader
   * of the cell sees the attribution.
   */
  readonly relayed: ReadonlyArray<Bundle.RfcFinding>
  /**
   * Scripted parties' violations the document does not state: the source
   * capture's faults, not this ruling's to take: information that fails no
   * cell, counted under its rule.
   */
  readonly source: ReadonlyArray<Bundle.RfcFinding>
}

/** The ruling of a cell that was never audited, or carries no charge at all. */
export const NOTHING: Ruling = { inherited: [], charged: [], relayed: [], source: [] }

/** The findings the document attributes to the party whose violation the SUT relayed. */
export const relayedOf = (findings: ReadonlyArray<Bundle.RfcFinding>): ReadonlyArray<Bundle.RfcFinding> =>
  findings.filter((f) => f.caused_by !== undefined)

/** The scripted parties' violations the document does not state. */
export const sourceOf = (findings: ReadonlyArray<Bundle.RfcFinding>): ReadonlyArray<Bundle.RfcFinding> =>
  findings.filter((f) => f.source_fault === true)

/** Every finding of an audit; none where the lane recorded nothing or wrote no file. */
export const findingsOf = (
  audit: Bundle.RunRfcAudit | undefined
): ReadonlyArray<Bundle.RfcFinding> =>
  audit === undefined || audit.status !== "audited" ? [] : audit.findings

/** A Via branch as the audit prints it: the RFC 3261 magic cookie and what follows it. */
const BRANCH = /branch (z9hG4bK[^\s,;)]+)/

/** Every whole occurrence of `party` in a detail: not part of a longer address or name. */
const partyPattern = (party: string): RegExp =>
  new RegExp(`(?<![0-9A-Za-z.])${party.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![0-9A-Za-z])`, "g")

/**
 * The offending content a `detail` states: the rule's own words with the
 * TRANSACTION IDENTITY erased, because the SUT relays a message onto a dialog
 * and a transaction of its own and the same deviation is then reported under
 * two Call-IDs, two CSeqs and two Via branches — and with every mention of
 * the party it charges (`party`) erased, because the same deviation is then
 * sent by two parties.
 *
 * Everything else — every value the rule printed — is kept, so two findings
 * compare equal only where the rule found the same thing wrong. A branch is
 * erased only with its cookie: a rule charging a branch WITHOUT one prints the
 * offending value, and that value is the content.
 */
export const contentOf = (detail: string, party?: string): string =>
  (party === undefined || party === "" ? detail : detail.replace(partyPattern(party), "~"))
    .replace(/callId [^\s,)]+/g, "callId ~")
    .replace(/CSeq \d+/g, "CSeq ~")
    .replace(new RegExp(BRANCH.source, "g"), "branch ~")

/** The SIP body of a recorded datagram as a comparable key (standard base64); empty where it carries none. */
const bodyOf = (m: Bundle.RecordedMessage): string => {
  const body = Wire.headBodyOf(m).body
  return body.length === 0 ? "" : Wire.base64Of(body)
}

/**
 * The body as the carried-body arm compares it, each line byte for byte (one
 * character per byte, its terminator included), section by section: the
 * session level, then each `m=` section in its order. An SDP `o=` line, which
 * a B2BUA re-originates on its own leg (RFC 3264 §8), is left out; a
 * section's `a=` lines compare in any order, every other line in its order.
 */
const carriedBodyOf = (m: Bundle.RecordedMessage): string => {
  const sections: Array<{ readonly lines: Array<string>; readonly attributes: Array<string> }> = []
  let section = { lines: new Array<string>(), attributes: new Array<string>() }
  sections.push(section)
  for (const line of Wire.latin1Of(Wire.headBodyOf(m).body).split(/(?<=\n)/)) {
    if (line.startsWith("o=")) continue
    if (line.startsWith("m=")) {
      section = { lines: [], attributes: [] }
      sections.push(section)
    }
    const into = line.startsWith("a=") ? section.attributes : section.lines
    into.push(line)
  }
  return sections.map((s) => [...s.lines, ...s.attributes.sort()].join("")).join("")
}

/** The datagram's head as text; an opaque line's reads one character per byte. */
const headOf = (m: Bundle.RecordedMessage): string => Wire.headBodyOf(m).head

/** One header's value, first occurrence, or `undefined` where the message has none. */
const headerOf = (m: Bundle.RecordedMessage, name: string): string | undefined => {
  const prefix = `${name.toLowerCase()}:`
  for (const line of headOf(m).split("\r\n")) {
    if (line.length === 0) break
    if (line.toLowerCase().startsWith(prefix)) return line.slice(prefix.length).trim()
  }
  return undefined
}

/** The status code of a recorded response, or `undefined` where the datagram is a request. */
const statusOf = (m: Bundle.RecordedMessage): string | undefined => /^SIP\/2\.0 (\d{3}) /.exec(headOf(m))?.[1]

/** The method a datagram's CSeq names, or `undefined` where it has none. */
const methodOf = (m: Bundle.RecordedMessage): string | undefined => headerOf(m, "CSeq")?.split(/\s+/)[1]

/** A recorded datagram with the leg whose recording holds it (`recording/<leg>.jsonl`). */
export type LegMessage = Bundle.RecordedMessage & { readonly leg: string }

/**
 * The datagram a finding names as its offending message, read as its first
 * emission: a retransmission (`repeat_of`) stands for the original it repeats,
 * so the SUT's original is never ordered by its own repeat. `undefined` where
 * the finding names none the recording holds.
 */
const offendingOf = (finding: Bundle.RfcFinding, recording: ReadonlyArray<LegMessage>): LegMessage | undefined => {
  const at = finding.offending_message
  if (at === undefined) return undefined
  const on = (seq: number) => recording.find((m) => m.leg === at.leg && m.seq === seq)
  const named = on(at.seq)
  return named?.repeat_of === undefined ? named : on(named.repeat_of)
}

/** A datagram's CSeq, number and method, its whitespace collapsed; `undefined` where it has none. */
const cseqOf = (m: Bundle.RecordedMessage): string | undefined => headerOf(m, "CSeq")?.split(/\s+/).join(" ")

/**
 * The request a response answers: the first emission on the response's own
 * leg, sent the other way, of the same Call-ID and CSeq, no later than the
 * response. `undefined` where `m` is a request or its leg holds no such request.
 */
const requestOf = (m: LegMessage, recording: ReadonlyArray<LegMessage>): LegMessage | undefined => {
  if (statusOf(m) === undefined) return undefined
  const callId = headerOf(m, "Call-ID")
  const cseq = cseqOf(m)
  return recording.find((r) =>
    r.leg === m.leg &&
    r.dir !== m.dir &&
    r.repeat_of === undefined &&
    r.at_us <= m.at_us &&
    statusOf(r) === undefined &&
    headerOf(r, "Call-ID") === callId &&
    cseqOf(r) === cseq
  )
}

/**
 * Whether the SUT's datagram this charge names carries a body an actor had
 * already put on the wire unchanged but for its `o=` line and the order of its
 * `a=` lines within a section ({@link carriedBodyOf}), within the SUT's
 * transaction: emitted no earlier than the request the SUT's response answers
 * on its own leg, and no later than the SUT's datagram. A body an actor sent
 * before that request is one the SUT kept, not one it relayed; a response
 * whose request its leg does not hold carries nothing inherited.
 *
 * `dir` is the leg actor's vantage: `out` is what the actor emitted, `in` what
 * reached it — the SUT's own output. An empty body evidences nothing and is
 * never a match.
 */
const carriesAPeersBody = (finding: Bundle.RfcFinding, recording: ReadonlyArray<LegMessage>): boolean => {
  const sut = offendingOf(finding, recording)
  if (sut === undefined || sut.dir !== "in" || bodyOf(sut) === "") return false
  const answers = statusOf(sut) !== undefined
  const asked = answers ? requestOf(sut, recording) : undefined
  if (answers && asked === undefined) return false
  const since = asked?.at_us ?? -Infinity
  const body = carriedBodyOf(sut)
  return recording.some((m) =>
    m.dir === "out" && m.at_us >= since && m.at_us <= sut.at_us && bodyOf(m) !== "" && carriedBodyOf(m) === body
  )
}

/**
 * Whether the SUT's datagram this charge names is a bodiless RESPONSE
 * relaying one an actor emitted: the offending message of one of the actor's
 * same-content findings (`committed`), `out`, bodiless, same status code and
 * CSeq method, on another Call-ID, answering a request the SUT sent no earlier
 * than the request its own response answers, and emitted no later than the
 * SUT's response. A 100 (Trying) is hop by hop (RFC 3261 §16.7) and never
 * relayed.
 *
 * The order is the guard: a response the SUT composes itself has no peer
 * response inside its transaction to inherit from, and a peer response after
 * the SUT's proves nothing about what the SUT relayed. Equal clocks read as
 * relayed — `at_us` is coarser than a relay, and with both sides named by
 * their own finding the same tick is the relay, not a coincidence.
 */
const relaysAPeersResponse = (
  finding: Bundle.RfcFinding,
  committed: ReadonlyArray<Bundle.RfcFinding>,
  recording: ReadonlyArray<LegMessage>
): boolean => {
  const sut = offendingOf(finding, recording)
  if (sut === undefined || sut.dir !== "in" || bodyOf(sut) !== "") return false
  const status = statusOf(sut)
  const method = methodOf(sut)
  if (status === undefined || status === "100" || method === undefined) return false
  const asked = requestOf(sut, recording)
  if (asked === undefined) return false
  const callId = headerOf(sut, "Call-ID")
  return committed.some((f) => {
    const peer = offendingOf(f, recording)
    if (peer === undefined) return false
    const relayed = requestOf(peer, recording)
    return relayed !== undefined &&
      relayed.at_us >= asked.at_us &&
      peer.dir === "out" &&
      peer.at_us <= sut.at_us &&
      bodyOf(peer) === "" &&
      statusOf(peer) === status &&
      methodOf(peer) === method &&
      headerOf(peer, "Call-ID") !== callId
  })
}

/**
 * The run's own reading of its gating charges. `findings` is the WHOLE audit —
 * the peer findings it holds are the evidence — and `recording` every leg's
 * messages, each with its leg.
 */
export const ruling = (
  findings: ReadonlyArray<Bundle.RfcFinding>,
  recording: ReadonlyArray<LegMessage>
): Ruling => {
  const peers = findings.filter((f) => f.actor !== undefined)
  const inherited: Array<Bundle.RfcFinding> = []
  const charged: Array<Bundle.RfcFinding> = []
  let sips: ReadonlyArray<RecordedSip> | undefined
  for (const finding of findings.filter((f) => f.gating)) {
    if (finding.actor !== undefined) {
      charged.push(finding)
      continue
    }
    const content = contentOf(finding.detail, finding.charged)
    const committed = peers.filter(
      (f) => f.rule === finding.rule && contentOf(f.detail, f.charged) === content
    )
    const relayed = (committed.length > 0 &&
      (carriesAPeersBody(finding, recording) || relaysAPeersResponse(finding, committed, recording))) ||
      carriedFromTheOtherLeg(finding, sips ??= recordedSipsOf(recording))
    if (relayed) inherited.push(finding)
    else charged.push(finding)
  }
  return { inherited, charged, relayed: relayedOf(findings), source: sourceOf(findings) }
}

/** The rules a set of findings names, deduplicated and sorted. */
export const rulesOf = (findings: ReadonlyArray<Bundle.RfcFinding>): ReadonlyArray<string> =>
  [...new Set(findings.map((f) => f.rule))].sort()
