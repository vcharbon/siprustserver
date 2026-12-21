/**
 * The parts a call's media is declared with (`PCAP2TEST_PIVOT_V3.md` §12.2, §12.3), beside the call
 * kit of `../call.ts`. Three things are stated apart, none knowing the others:
 *
 * - what a party says, a {@link Timeline} of one leg: one talk after another, each from a named
 *   source (an SSRC of its own), from a named socket, with the leaps its numbering makes, and how
 *   much of it is to be heard;
 * - the network it crosses, `paths` of {@link MediaCall.cell}: an ordered list of hops;
 * - what a leg must hear, {@link LegExpectations}.
 *
 * A call's flow is written once for a {@link System} that relays a re-INVITE to the other party and
 * for one that answers it itself.
 */
import { CallFlow } from "@sip/basic-case"
import type { CompiledCell } from "@sip/rig"
import {
  type Answered,
  answer,
  type Body,
  CAPABILITIES,
  type CaseMedia,
  type CasePath,
  cellOf,
  checking,
  checksOf,
  Descriptions,
  type Direction,
  dial,
  hangUp,
  type Leg,
  type MediaStream,
  type Party,
  type Placed,
  provisional,
  type Relayed,
  reoffer,
  streamOf
} from "../call.ts"

/** What a case needs to know of the system it runs against. */
export interface System {
  /** Whether a re-INVITE reaches the other party, or the system answers it. */
  readonly reinvites: "relayed" | "answered"
}

/** A digit a talk carries as an RFC 4733 event, `atMs` into it. */
export interface Digit {
  readonly atMs: number
  readonly digit: number
}

/** One talk of a timeline, without a pause. */
export interface Talking {
  readonly ms: number
  /** The silence before it, after the talk before. */
  readonly pauseMs?: number
  /** Who speaks, by name: a name new to the leg is a new SSRC, one it had goes on in its numbering. Absent, the talk before's. */
  readonly source?: string
  /** How far its numbering leaps from where the time puts it, under the same SSRC. */
  readonly leap?: { readonly timestampMs?: number; readonly sequence?: number }
  readonly marker?: boolean
  /** The socket it leaves from, by name; absent, the leg's own. */
  readonly socket?: string
  readonly digits?: ReadonlyArray<Digit>
  /** How much of it is to be heard, `all` where absent: `any` is shown and never judged. */
  readonly heard?: "all" | "nothing" | "any"
  /** The socket of the other leg it must arrive on. */
  readonly on?: string
}

/** How many packets a digit takes, its three ends among them (RFC 4733 §2.5.1.4). */
const DIGIT_PACKETS = 8

/** The packet time of every talk, in ms. */
const PTIME_MS = 20

/** The source of a talk naming none. */
const FIRST_SOURCE = "first"

/** What one leg's party says, in order, from a step of the call: each talk starts where the one before ended. */
export class Timeline {
  readonly streams: Array<MediaStream> = []
  private source = FIRST_SOURCE

  constructor(
    private readonly leg: Leg,
    private readonly ssrcOf: (source: string) => { readonly ssrc: number; readonly known: boolean },
    private step: string,
    private ms: number,
    private readonly beside: boolean
  ) {}

  /** The next talk starts `ms` after `step`, over whatever of the one before is left. */
  at(step: string, ms = PTIME_MS): this {
    this.step = step
    this.ms = ms
    return this
  }

  talk(talking: Talking): this {
    this.source = talking.source ?? this.source
    const { ssrc, known } = this.ssrcOf(this.source)
    const from = this.ms + (talking.pauseMs ?? 0)
    const { timestampMs = 0, sequence = 0 } = talking.leap ?? {}
    const { telephone_events, ...stream } = streamOf({
      leg: this.leg,
      sender: "peer",
      step: this.step,
      ssrc,
      spurts: [{ fromMs: 0, untilMs: talking.ms - PTIME_MS }],
      events: (talking.digits ?? []).map(({ atMs }) => ({ atMs, packets: DIGIT_PACKETS }))
    })
    const digits = (telephone_events ?? []).map((event, at) => ({ ...event, digit: talking.digits?.[at]?.digit ?? 0 }))
    const leaps = {
      ...(timestampMs === 0 ? {} : { timestamp_leap_us: timestampMs * 1000 }),
      ...(sequence === 0 ? {} : { sequence_leap: sequence })
    }
    const expects = talking.heard !== undefined || talking.on !== undefined
    this.streams.push({
      ...stream,
      start: { step: this.step, after_us: from * 1000 },
      ...(digits.length === 0 ? {} : { telephone_events: digits }),
      play: {
        ...(talking.socket === undefined ? {} : { socket: talking.socket }),
        ...(this.beside ? { beside: true } : {}),
        ...(known ? { continues: leaps } : {}),
        ...(talking.marker === undefined ? {} : { marker: talking.marker }),
        ...(expects ? { expect: { heard: talking.heard ?? "all", ...(talking.on === undefined ? {} : { on: talking.on }) } } : {})
      }
    })
    this.ms = from + talking.ms
    return this
  }
}

/** What a leg's party holds beside its own socket, and what the numbering it hears must be. */
export interface LegExpectations {
  readonly sockets?: ReadonlyArray<string>
  /** Sockets that are no party of the call: the system must neither relay what they send nor send them anything. */
  readonly strangers?: ReadonlyArray<string>
  /** What the system sends the leg must never leap under one SSRC (RFC 3550 §5.1). */
  readonly cleanNumbering?: boolean
}

/** What a party states of its session in an offer or an answer. */
export interface Stated {
  readonly direction?: Direction
  /** The socket it states, by name; absent, the leg's own. */
  readonly socket?: string
}

/**
 * The direction a description carrying `stated` on must state: one that is not `sendrecv`, which a
 * description need not write (RFC 4566 §6). One that closes a direction the parties left open shows
 * in what is not heard.
 */
const closed = ({ direction }: Stated): Relayed => (direction === undefined || direction === "sendrecv" ? {} : { direction })

/** What a cell states beside its call. */
export interface MediaCell {
  readonly title: string
  readonly note: string
  readonly A?: LegExpectations
  readonly B?: LegExpectations
  readonly paths?: ReadonlyArray<CasePath>
}

const PARTY_OF: Record<Leg, Party> = { A: "caller", B: "callee" }

/** One call of two parties, and what each of them says. */
export class MediaCall {
  readonly flow = new CallFlow()
  private readonly descriptions = new Descriptions()
  private readonly timelines: Array<Timeline> = []
  private readonly sources = new Map<string, number>()
  private readonly versions: Record<Leg, number> = { A: 0, B: 0 }
  private readonly invites: Record<Leg, number> = { A: 1, B: 0 }
  private reoffered = false

  /** A call to `number`, its descriptions binding telephone events where `events`. */
  constructor(private readonly system: System, private readonly number: string, private readonly events = false) {}

  /** The next description of `leg`'s party. */
  describe(leg: Leg, stated: Stated = {}): Body {
    this.versions[leg] += 1
    return this.descriptions.of(PARTY_OF[leg], {
      version: this.versions[leg],
      direction: stated.direction ?? "sendrecv",
      ...(this.events ? { events: true } : {}),
      ...(stated.socket === undefined ? {} : { socket: stated.socket })
    })
  }

  /** The caller's INVITE reaching the called party: that arrival's step. */
  dial(): string {
    return dial(this.flow, this.describe("A"), {}, this.number).reached
  }

  /** The call dialled, rung and answered. */
  connect(): Answered {
    const ringing = provisional(this.flow, { from: this.dial(), ms: 20 }, 180)
    return this.answer({ from: ringing.sent, ms: 40 })
  }

  /** The called party's answer. */
  answer(at: Placed, stated: Stated = {}): Answered {
    return answer(this.flow, at, this.describe("B", stated))
  }

  /**
   * The party on `by` offers again what `offers` states, answered what `answers` states: by the other
   * party where the system relays a re-INVITE, else by the system. Where the answer reached it.
   */
  reoffer(at: Placed, offers: Stated = {}, answers: Stated = {}, by: Leg = "A"): string {
    this.reoffered = true
    this.invites[by] += 1
    const cseq = this.invites[by]
    const offer = this.describe(by, offers)
    if (this.system.reinvites === "relayed") {
      return reoffer(this.flow, at, cseq, offer, this.describe(by === "A" ? "B" : "A", answers), { offer: closed(offers), answer: closed(answers) }, by).answered
    }
    const reinvite = this.flow.send(by, { method: "INVITE", headers: [...CAPABILITIES], body: offer }, { from: at.from, ms: at.ms })
    this.flow.expect(by, { status: 100, reason: "Trying", "cseq-method": "INVITE", cseq }, { from: reinvite, auto: true })
    const answered = this.flow.expect(by, { status: 200, reason: "OK", "cseq-method": "INVITE", body: { mode: "sdp-present" } }, {
      from: reinvite,
      ...checking(checksOf(closed(answers)))
    })
    this.flow.send(by, { method: "ACK", cseq }, { from: answered, auto: true })
    return answered
  }

  /** The caller offers again what `offers` states and the called party refuses it 488 (RFC 3261 §14.2): where the refusal reached the caller. */
  refused(at: Placed, offers: Stated): string {
    this.invites.A += 1
    const cseq = this.invites.A
    const { flow } = this
    const reinvite = flow.send("A", { method: "INVITE", headers: [...CAPABILITIES], body: this.describe("A", offers) }, { from: at.from, ms: at.ms })
    flow.expect("A", { status: 100, reason: "Trying", "cseq-method": "INVITE", cseq }, { from: reinvite, auto: true })
    const reached = flow.expect("B", { method: "INVITE", body: { mode: "sdp-present" } }, { from: reinvite })
    const no = flow.send("B", { status: 488, reason: "Not Acceptable Here", "cseq-method": "INVITE" }, { from: reached })
    flow.expect("B", { method: "ACK", cseq }, { from: no, auto: true })
    const refused = flow.expect("A", { status: 488, "cseq-method": "INVITE" }, { from: no })
    flow.send("A", { method: "ACK", cseq }, { from: refused, auto: true })
    return refused
  }

  /** The caller hangs up `ms` after `from`. */
  hangUp(from: string, ms: number): void {
    hangUp(this.flow, { from, ms })
  }

  /** What `leg`'s party says from `step` on. */
  says(leg: Leg, step: string, ms = PTIME_MS): Timeline {
    return this.timeline(leg, step, ms, false)
  }

  /** What `leg`'s other sockets say from `step` on, beside what its party says. */
  saysBeside(leg: Leg, step: string, ms = PTIME_MS): Timeline {
    return this.timeline(leg, step, ms, true)
  }

  private timeline(leg: Leg, step: string, ms: number, beside: boolean): Timeline {
    const ssrcOf = (source: string) => {
      const name = `${leg} ${source}`
      const known = this.sources.get(name)
      const ssrc = known ?? this.sources.size + 1
      this.sources.set(name, ssrc)
      return { ssrc, known: known !== undefined }
    }
    const timeline = new Timeline(leg, ssrcOf, step, ms, beside)
    this.timelines.push(timeline)
    return timeline
  }

  /** The call as a cell. A case whose re-INVITE the system answers is another one than where it relays it, and says so in its title. */
  cell(cell: MediaCell): CompiledCell.CompiledCell {
    const answered = this.reoffered && this.system.reinvites === "answered"
    const title = answered ? `${cell.title}, the system answering` : cell.title
    const call = cellOf({ title, note: cell.note, flow: this.flow, descriptions: this.descriptions, talks: [] })
    const legs = (["A", "B"] as const).flatMap((leg) => legMedia(leg, cell[leg]))
    const media: CaseMedia = {
      streams: this.timelines.flatMap((timeline) => timeline.streams),
      ...(legs.length === 0 ? {} : { legs })
    }
    const paths = cell.paths === undefined ? {} : { paths: cell.paths }
    return { ...call, document: { ...call.document, media, ...paths }, planes: ["signalling", "media"] }
  }
}

const legMedia = (leg: Leg, stated: LegExpectations | undefined): NonNullable<CaseMedia["legs"]> => {
  if (stated === undefined) return []
  const sockets = [
    ...(stated.sockets ?? []).map((name) => ({ name })),
    ...(stated.strangers ?? []).map((name) => ({ name, stranger: true }))
  ]
  return [{ leg, ...(sockets.length === 0 ? {} : { sockets }), ...(stated.cleanNumbering === true ? { clean_numbering: true } : {}) }]
}

/** The party a case of number `n` dials: each case its own, so that a system routing by the number tells them apart. */
export const numberOf = (n: number): string => `sip:55502${String(n).padStart(2, "0")}@biloxi.example.com`
