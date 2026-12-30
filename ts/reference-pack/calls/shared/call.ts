/**
 * The parts the calls of this directory are written with, on the step builder and document of
 * `@sip/basic-case` (`CallFlow`, `callDocumentOf`): the two parties and what they support, their
 * session descriptions (RFC 3264 offer/answer, one PCMU stream, RFC 4566), the steps a call
 * opens, answers, offers again and ends with, each arrival of a description checked for the lines
 * the system must relay, a party's talk as a stream in shape mode (`PCAP2TEST_PIVOT_V3.md` §12),
 * and the cell. Leg `A` is the caller's, toward the system; leg `B` the called party's, from it.
 * A lane rewrites each description's connection address and media port to the party's own, so the
 * addresses here are RFC 5737 documentation ones. A source of cells imports this module; it is no
 * case source itself.
 */
import { callDocumentOf, CallFlow, idOf, REWRITE } from "@sip/basic-case"
import type { CompiledCell } from "@sip/rig"

/** A message as the step builder states it. */
export type MsgSpec = Parameters<CallFlow["send"]>[1]

/** A header as a message states it. */
type Header = NonNullable<MsgSpec["headers"]>[number]

/** The media a document carries (`@sip/contracts` `CaseMedia`). */
export type CaseMedia = NonNullable<ReturnType<typeof callDocumentOf>["media"]>

/** One stream of a document's media. */
export type MediaStream = CaseMedia["streams"][number]

/** The network between a document's parties and the system (`@sip/contracts` `CasePath`). */
export type CasePath = NonNullable<ReturnType<typeof callDocumentOf>["paths"]>[number]

/** The calling party. */
export const CALLER = "sip:alice@atlanta.example.com"

/** The called party: the INVITE's Request-URI and To. */
export const CALLEE = "sip:bob@biloxi.example.com"

/** The methods each party accepts (RFC 3261 §20.5) and the extensions it supports, none (§20.37). */
export const CAPABILITIES: ReadonlyArray<Header> = [
  { name: "Allow", value: "INVITE, ACK, CANCEL, BYE, OPTIONS" },
  { name: "Supported", value: "" }
]

/** The packet time of every stream, in µs (RFC 3551 §4.5.14). */
const PTIME_US = 20_000

/** How long after its step a party starts talking, in µs. */
const TALK_AFTER_US = 20_000

/** The PCMU payload type (RFC 3551 §6). */
const PCMU = 0

/** The media clock ticks of one PCMU packet at 8 kHz. */
const TIMESTAMP_STEP = 160

/** The dynamic payload type a description binds telephone events to (RFC 4733 §7.1), the one the replay's player sends them on. */
const EVENT_PT = 101

/** The line binding {@link EVENT_PT} to telephone events (RFC 4733 §7.1.1). */
const EVENTS_BOUND = `a=rtpmap:${EVENT_PT} telephone-event/8000`

/** The direction a description states for its stream (RFC 3264 §5.1). */
export type Direction = "sendrecv" | "sendonly" | "recvonly" | "inactive"

/** A party's description: its session's version (RFC 4566 §5.2), its direction, whether it lists telephone events, and the socket of the party it states, its own where absent. */
export interface Description {
  readonly version: number
  readonly direction: Direction
  readonly events?: boolean
  readonly socket?: string
}

/** A connection address and a media port a description states. */
interface MediaAt {
  readonly address: string
  readonly port: number
}

/** The address and media port each party's descriptions state, which the lane rewrites to the party's own. */
const MEDIA_OF = {
  caller: { address: "192.0.2.10", port: 49170 },
  callee: { address: "192.0.2.20", port: 49172 }
} as const

/** An address and media port no endpoint of a lane holds: a description stating it is sent as written. */
const UNHELD: MediaAt = { address: "192.0.2.30", port: 49174 }

/** A party of the call. */
export type Party = keyof typeof MEDIA_OF

/** The text of description `d` at `media`. */
const sdpOf = ({ address, port }: MediaAt, d: Description): string => {
  const events = d.events === true ? [EVENTS_BOUND, `a=fmtp:${EVENT_PT} 0-15`] : []
  return [
    "v=0",
    `o=- 1 ${d.version} IN IP4 ${address}`,
    "s=-",
    `c=IN IP4 ${address}`,
    "t=0 0",
    `m=audio ${port} RTP/AVP ${PCMU}${d.events === true ? ` ${EVENT_PT}` : ""}`,
    `a=rtpmap:${PCMU} PCMU/8000`,
    ...events,
    `a=${d.direction}`,
    ""
  ].join("\r\n")
}

/** A message body: a description by its resource path, rewritten to the party's address and port. */
export type Body = NonNullable<MsgSpec["body"]>

/** The descriptions a call's parties send, each a resource of the cell under its own path. */
export class Descriptions {
  readonly resources: Record<string, string> = {}

  /** The body carrying `party`'s description `d`, rewritten to the party's address and port. */
  of(party: Party, d: Description): Body {
    const ref = `resources/${party}-v${d.version}-${d.direction}${d.events === true ? "-events" : ""}.sdp`
    this.resources[ref] = sdpOf(MEDIA_OF[party], d)
    return { ref, rewrite: [...REWRITE], ...(d.socket === undefined ? {} : { socket: d.socket }) }
  }

  /** The body carrying description `d` at {@link UNHELD}, sent as written: media sent toward it reaches no endpoint. */
  unheld(d: Description): Body {
    const ref = `resources/unheld-v${d.version}-${d.direction}.sdp`
    this.resources[ref] = sdpOf(UNHELD, d)
    return { ref, "content-type": "application/sdp" }
  }
}

/** A check an expect states on the message it matches (`@sip/contracts` `Check`). */
type Check = NonNullable<NonNullable<Parameters<CallFlow["expect"]>[2]>["checks"]>[number]

/** What a description the system relays to a party must state: its stream's direction, and the binding of telephone events. */
export interface Relayed {
  readonly direction?: Direction
  readonly events?: boolean
}

/** `text` matched literally inside a regular expression. */
const literal = (text: string): string => text.replace(/[\\^$.|?*+()[\]{}]/g, "\\$&")

/** The check that a message's body holds the line `line` whole (RFC 4566 §5: one `<type>=<value>` per line). */
const holdsLine = (line: string): Check => ({ field: "body", op: "regex", value: `(?m)^${literal(line)}\\r?$` })

/** The checks that a relayed description states what `relayed` names (RFC 3264 §5.1, RFC 4733 §7.1.1). */
export const checksOf = (relayed: Relayed): ReadonlyArray<Check> => [
  ...(relayed.direction === undefined ? [] : [holdsLine(`a=${relayed.direction}`)]),
  ...(relayed.events === true ? [holdsLine(EVENTS_BOUND)] : [])
]

/** `checks` as an expect's option, none where empty. */
export const checking = (checks: ReadonlyArray<Check>): { checks?: ReadonlyArray<Check> } => (checks.length === 0 ? {} : { checks })

/** The steps a call opens with: the caller's INVITE with its offer, the system's 100 recorded, the INVITE reaching the called party. */
export interface Dialled {
  readonly invite: string
  readonly reached: string
}

/**
 * The caller's INVITE carrying `offer` to the called party `callee` (its Request-URI and To,
 * {@link CALLEE} by default) through the system (RFC 3261 §13.2.1), its relayed offer stating
 * `relayed`.
 */
export const dial = (flow: CallFlow, offer: Body, relayed: Relayed = {}, callee: string = CALLEE): Dialled => {
  const invite = flow.send("A", {
    method: "INVITE",
    ruri: { frozen: callee },
    from: { frozen: CALLER },
    to: { frozen: callee },
    headers: [...CAPABILITIES],
    body: offer
  })
  flow.expect("A", { status: 100, reason: "Trying", "cseq-method": "INVITE", cseq: 1 }, { from: invite, auto: true })
  const reached = flow.expect("B", { method: "INVITE", body: { mode: "sdp-present" } }, { from: invite, ...checking(checksOf(relayed)) })
  return { invite, reached }
}

/** Where a provisional or a final sits: its dwell after a step, and the early dialogs it rides on each leg where the INVITE forked. */
export interface Placed {
  readonly from: string
  readonly ms: number
  readonly fork?: string
  readonly relayed?: string
}

/** The early-dialog placement of a step on `early`, none where absent. */
const riding = (early: string | undefined): { early?: string } => (early === undefined ? {} : { early })

/**
 * The called party's provisional `status` reaching the caller, with `body` where it carries a
 * description (an unreliable 18x may carry the answer, RFC 3261 §13.2.1): the ids of its send
 * on leg B and of its arrival on leg A.
 */
export const provisional = (flow: CallFlow, at: Placed, status: 180 | 183, body?: Body): { sent: string; heard: string } => {
  const reason = status === 180 ? "Ringing" : "Session Progress"
  const sent = flow.send("B", { status, reason, "cseq-method": "INVITE", ...(body === undefined ? {} : { body }) }, {
    from: at.from,
    ms: at.ms,
    ...riding(at.fork)
  })
  const heard = flow.expect(
    "A",
    { status, reason, "cseq-method": "INVITE", ...(body === undefined ? {} : { body: { mode: "sdp-present" } }) },
    { from: sent, ...riding(at.relayed) }
  )
  return { sent, heard }
}

/** The steps of an answered INVITE: the 200's arrival at the caller, its ACK's arrival at the called party. */
export interface Answered {
  readonly answered: string
  readonly acked: string
}

/**
 * The called party's 200 carrying `answerBody`, the caller's arrival checked a 200 whose relayed
 * answer states `relayed`, and both ACKs (RFC 3261 §13.2.2.4, §13.3.1.4); where the INVITE
 * forked, on the early dialog `at.fork` of leg B and its relayed `at.relayed` of leg A.
 */
export const answer = (flow: CallFlow, at: Placed, answerBody: Body, relayed: Relayed = {}): Answered => {
  const ok = flow.send("B", { status: 200, reason: "OK", "cseq-method": "INVITE", headers: [...CAPABILITIES], body: answerBody }, {
    from: at.from,
    ms: at.ms,
    ...riding(at.fork)
  })
  const answered = flow.expect("A", { status: 200, reason: "OK", "cseq-method": "INVITE", body: { mode: "sdp-present" } }, {
    from: ok,
    checks: [{ field: "status", op: "eq", value: "200" }, ...checksOf(relayed)],
    ...riding(at.relayed)
  })
  const ack = flow.send("A", { method: "ACK", cseq: 1 }, { from: answered, auto: true })
  const acked = flow.expect("B", { method: "ACK", cseq: 1 }, { from: ack, auto: true, ...riding(at.fork) })
  return { answered, acked }
}

/** What the relayed offer and the relayed answer of an offer/answer exchange each state. */
export interface Exchange {
  readonly offer: Relayed
  readonly answer: Relayed
}

/** A leg of the call: `A` the caller's, toward the system; `B` the called party's, from it. */
export type Leg = "A" | "B"

/** The leg across the system from `leg`. */
const across = (leg: Leg): Leg => (leg === "A" ? "B" : "A")

/**
 * The re-INVITE of CSeq `cseq` the party on `by` (the caller by default) sends carrying `offer`
 * from `at`, reaching the other party stating `relayed.offer`, answered `answerBody`, which
 * reaches the offerer stating `relayed.answer`, and acknowledged on both legs (RFC 3261 §14, RFC
 * 3264 §8). `cseq` is the offerer's own count in the dialog (§12.2.1.1): the called party's starts
 * at its first request.
 */
export const reoffer = (flow: CallFlow, at: Placed, cseq: number, offer: Body, answerBody: Body, relayed: Exchange, by: Leg = "A"): Answered => {
  const other = across(by)
  const reinvite = flow.send(by, { method: "INVITE", headers: [...CAPABILITIES], body: offer }, { from: at.from, ms: at.ms })
  flow.expect(by, { status: 100, reason: "Trying", "cseq-method": "INVITE", cseq }, { from: reinvite, auto: true })
  const reached = flow.expect(other, { method: "INVITE", body: { mode: "sdp-present" } }, { from: reinvite, ...checking(checksOf(relayed.offer)) })
  const ok = flow.send(other, { status: 200, reason: "OK", "cseq-method": "INVITE", headers: [...CAPABILITIES], body: answerBody }, {
    from: reached
  })
  const answered = flow.expect(by, { status: 200, reason: "OK", "cseq-method": "INVITE", body: { mode: "sdp-present" } }, {
    from: ok,
    ...checking(checksOf(relayed.answer))
  })
  const ack = flow.send(by, { method: "ACK", cseq }, { from: answered, auto: true })
  const acked = flow.expect(other, { method: "ACK", cseq }, { from: ack, auto: true })
  return { answered, acked }
}

/** The BYE of the party on `by` (the caller by default) from `at`, reaching the other party, which answers it 200 (RFC 3261 §15.1). */
export const hangUp = (flow: CallFlow, at: Placed, by: Leg = "A"): void => {
  const other = across(by)
  const bye = flow.send(by, { method: "BYE" }, { from: at.from, ms: at.ms })
  const byeIn = flow.expect(other, { method: "BYE" }, { from: bye })
  const byeOk = flow.send(other, { status: 200, reason: "OK", "cseq-method": "BYE" }, { from: byeIn })
  flow.expect(by, { status: 200, reason: "OK", "cseq-method": "BYE" }, { from: byeOk })
}

/** A span a party talks without a pause, in ms after its stream's first packet: its first and last packet. */
export interface Spurt {
  readonly fromMs: number
  readonly untilMs: number
}

/** A telephone event a party sends: its first packet, in ms after its stream's first packet, and its packets, the three ends included (RFC 4733 §2.5.1.4). */
export interface Event {
  readonly atMs: number
  readonly packets: number
}

/**
 * A party's talk on a leg: the leg, who sends (`peer` the leg's party, `sut` the system toward
 * it), the step it starts after, its SSRC, its spurts and events. A `sut` talk is informative:
 * the `media-leg` line prints it, and no line judges it.
 */
export interface Talk {
  readonly leg: "A" | "B"
  readonly sender: "peer" | "sut"
  readonly step: string
  readonly ssrc: number
  readonly spurts: ReadonlyArray<Spurt>
  readonly events?: ReadonlyArray<Event>
}

/** The PCMU packets of `spurt`, one per packet time from its first to its last. */
const packetsOf = (spurt: Spurt): number => (spurt.untilMs - spurt.fromMs) * 1000 / PTIME_US + 1

/** `talk` as a stream in shape mode: PCMU at 20 ms from {@link TALK_AFTER_US} after its step, its spurts as talkspurts. */
export const streamOf = (talk: Talk): MediaStream => {
  const packets = talk.spurts.reduce((sum, spurt) => sum + packetsOf(spurt), 0)
  const first = talk.spurts[0]?.fromMs ?? 0
  const last = talk.spurts[talk.spurts.length - 1]?.untilMs ?? 0
  const events = talk.events ?? []
  return {
    leg: talk.leg,
    sender: talk.sender,
    ssrc: talk.ssrc,
    start: { step: talk.step, after_us: TALK_AFTER_US },
    span_us: (last - first) * 1000,
    packets,
    payload_types: [{ pt: PCMU, packets, from_us: first * 1000, until_us: last * 1000 }],
    interval_us_p50: PTIME_US,
    timestamp_step: TIMESTAMP_STEP,
    talkspurts: talk.spurts.map((spurt) => ({ from_us: spurt.fromMs * 1000, until_us: spurt.untilMs * 1000 })),
    ...(events.length === 0 ? {} : { telephone_events: events.map((event) => ({ at_us: event.atMs * 1000, packets: event.packets })) })
  }
}

/** What a cell of this directory's calls states. */
export interface CallCell {
  readonly title: string
  readonly note: string
  readonly flow: CallFlow
  readonly descriptions: Descriptions
  readonly talks: ReadonlyArray<Talk>
}

/** The called party the first INVITE of `flow` dials (its To, as {@link dial} states it), {@link CALLEE} where it sends none. */
const calleeOf = (flow: CallFlow): string => {
  const to = flow.steps.find((step) => step.op === "send" && step.msg.method === "INVITE")?.msg.to
  return typeof to === "object" && to !== null && "frozen" in to ? String(to.frozen) : CALLEE
}

/**
 * The cell of `call`: its document, whose called party is the one its INVITE dials, with its
 * media where it talks (signalling and media asked for), else its signalling alone, claiming the
 * one call record the system writes of the call.
 */
export const cellOf = (call: CallCell): CompiledCell.CompiledCell => {
  const document = callDocumentOf({ title: call.title, caller: CALLER, callee: calleeOf(call.flow), note: call.note }, call.flow)
  const talks = call.talks.length > 0
  return {
    id: idOf(call.title),
    case: call.title,
    title: call.title,
    document: talks ? { ...document, media: { streams: call.talks.map(streamOf) } } : document,
    resources: { ...call.descriptions.resources, ...call.flow.resources },
    claims: { "call-records": { count: 1 } },
    planes: talks ? ["signalling", "media"] : ["signalling"]
  }
}
