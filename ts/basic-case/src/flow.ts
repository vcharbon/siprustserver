/**
 * The pivot step builder a shape writes its call with: one `send`, `expect`
 * or `inject` at a time, each step's id, its dwell, its dialog marking and
 * its wait on an inject derived here.
 *
 * A leg's 2xx to its INVITE confirms its dialog: every later step of the leg
 * is `in_dialog`, and the leg's first ACK after it is the one that
 * `confirms_dialog`. An ACK to a non-2xx final and a CANCEL belong to the
 * INVITE's own transaction (RFC 3261 §17.1.1.3, §9.1): the first confirms
 * nothing, the second and its response are not even `in_dialog`.
 *
 * A message the stack would not write is one the author states, in lines of an
 * ordinary `send` (`lines`, `omit`) or whole (`sendRaw`); the deviations and
 * the resources that carry it are the builder's.
 */
import { type Check, Deviation, Flow, type Msg, Tokens, type Violation } from "@sip/contracts"
import { type LegVariables, legVariables, type OwnVariables, ownVariables, type RawVariables, rawVariables, type StepVariables, stepVariables, type Variable } from "./raw.js"

/** What a step waits on: the step its dwell is measured from (the call's start where absent) and the dwell. */
export interface Timing {
  readonly from?: string
  readonly ms?: number
}

/**
 * The early dialog a step rides, where its leg's INVITE forked: the label the
 * leg gives that fork's To-tag (RFC 3261 §12.1, §13.2.2.4). Absent, the step
 * rides the leg's one dialog.
 */
export interface Fork {
  readonly early?: string
}

/** Where a step sits: its timing and the early dialog it rides. */
export interface Placement extends Timing, Fork {}

/** What an `expect` may state beside its placement. */
export interface ExpectOptions extends Placement {
  /** The message is the stack's own (a 100 Trying, a hop's ACK): recorded, never asserted. */
  readonly auto?: boolean
  readonly checks?: ReadonlyArray<Check.Check>
}

/** The RFC rules a message breaks by its author's intent: charged to its party as stated, never as a fault of the case. */
export interface Breaks {
  readonly breaks?: ReadonlyArray<Violation.RfcRule>
}

/** What a `send` may state beside its placement. */
export interface SendOptions extends Placement, Breaks {
  /** The stack sends it unasked (the ACK to a final). */
  readonly auto?: boolean
  /**
   * The lines the message carries in place of the stack's of those names, whatever they break; nothing
   * else is adjusted. The stack owns Via, From, To, Call-ID, CSeq, Contact, Route, Record-Route,
   * Max-Forwards, Content-Type and Content-Length. Any other line is one of the message's `headers`. A
   * line holds no literal `${`: write that message whole.
   */
  readonly lines?: StatedLines | ((own: OwnVariables) => StatedLines)
  /** The headers the stack writes and the message leaves out. */
  readonly omit?: ReadonlyArray<string>
}

/** What a stated line says after its name. */
export type LineValue = string | number | Variable

/** Stated lines by name, several of one name as a list; `start-line` is the whole first line. */
export type StatedLines = Readonly<Record<string, LineValue | ReadonlyArray<LineValue>>>

/** What a raw datagram counts as in the flow: the request's method, or the response's status and the method it answers. */
export type RawMsg = Pick<Msg.MsgSpec, "method" | "status" | "cseq-method">

/** `stated` as the lines of a deviation, in its order. */
const linesOf = (stated: StatedLines): ReadonlyArray<Deviation.StatedLine> =>
  Object.entries(stated).flatMap(([name, value]) => (Array.isArray(value) ? value : [value]).map((one) => ({ name, value: String(one) })))

const isInvite2xx = (msg: Msg.MsgSpec): boolean =>
  msg["cseq-method"] === "INVITE" && msg.status !== undefined && msg.status >= 200 && msg.status < 300

/**
 * The nodes of one call, in the order they were added: its steps and the
 * external events injected between them. The first `send` added after an
 * inject waits on it (`after`), so the call holds at the inject's point until
 * the lane's injector answered.
 */
export class CallFlow {
  readonly nodes: Array<Flow.FlowNode> = []
  /** What the messages the author stated break the rules with. */
  readonly deviations: Array<Deviation.Deviation> = []
  /** The rules the author says a message breaks, each with the leg whose party sends it. */
  readonly violations: Array<{ readonly rule: Violation.RfcRule; readonly step: string; readonly leg: string }> = []
  /** Each raw datagram, by its resource path. */
  readonly resources: Record<string, Uint8Array> = {}
  private silent: number | undefined
  private readonly confirmed = new Set<string>()
  private readonly ackOwed = new Set<string>()
  private awaited: Array<string> = []
  private next = 1
  private nextInject = 1

  /** The message steps, in order. */
  get steps(): ReadonlyArray<Flow.Step> {
    return this.nodes.filter(Flow.isStepNode)
  }

  /** Inject `action` once the step `after` completed: the node's id. */
  inject(action: string, after: string): string {
    const id = `i${this.nextInject++}`
    this.nodes.push({ id, op: "inject", action, after: [after] })
    this.awaited.push(id)
    return id
  }

  /** How long nothing may come after the last step, in ms, where the flow states it. */
  get silentMs(): number | undefined {
    return this.silent
  }

  /** The values `leg` holds when a message reading them is sent. */
  leg(leg: string): LegVariables {
    return legVariables(leg)
  }

  /** The values of the message `step` sent or took, for a later one. */
  step(step: string): StepVariables {
    return stepVariables(step)
  }

  /** Send `msg` on `leg`: the step's id. */
  send(leg: string, msg: Msg.MsgSpec, options: SendOptions = {}): string {
    const id = this.add(leg, "send", msg, options, options.auto === true ? { auto: true } : {})
    const stated = typeof options.lines === "function" ? options.lines(ownVariables(id)) : options.lines
    const lines = linesOf(stated ?? {})
    const omit = options.omit ?? []
    this.break(leg, id, options)
    if (lines.length > 0 || omit.length > 0) {
      this.deviate(id, {
        kind: Deviation.STATED_LINES,
        ...(lines.length > 0 ? { lines } : {}),
        ...(omit.length > 0 ? { omit: [...omit] } : {})
      })
    }
    return id
  }

  /** Send on `leg` the datagram `sip` (`raw.ts`) writes, exactly so, which the flow counts as `msg`: the step's id. */
  sendRaw(leg: string, msg: RawMsg, datagram: (own: RawVariables) => Uint8Array, options: Placement & Breaks = {}): string {
    const id = this.add(leg, "send", msg, options, {})
    const ref = `resources/${id}.sip`
    this.break(leg, id, options)
    this.resources[ref] = datagram(rawVariables(id))
    this.deviate(id, { kind: Deviation.RAW_MESSAGE, ref })
    return id
  }

  /** Nothing comes on any leg for `ms` after the last step, the flow's end: no step follows. */
  silence(ms: number): void {
    this.silent = ms
  }

  /** Expect `msg` on `leg`: the step's id. */
  expect(leg: string, msg: Msg.MsgSpec, options: ExpectOptions = {}): string {
    const checks = options.checks ?? []
    return this.add(leg, "expect", msg, options, {
      ...(options.auto === true ? { auto: true } : {}),
      check: options.auto === true ? "record" : "assert",
      ...(checks.length > 0 ? { checks: [...checks] } : {})
    })
  }

  private break(leg: string, step: string, { breaks }: Breaks): void {
    this.violations.push(...(breaks ?? []).map((rule) => ({ rule, step, leg })))
  }

  private deviate(step: string, stated: Omit<Deviation.Deviation, "id" | "step">): void {
    this.deviations.push({ id: `d${this.deviations.length + 1}`, step, ...stated })
  }

  private add(leg: string, op: Flow.Op, msg: Msg.MsgSpec, timing: Placement, fields: Partial<Flow.Step>): string {
    if (this.silent !== undefined) {
      throw new Error("a step follows `silence`, which ends the flow: before the last step, the next one's `ms` is the watch")
    }
    const id = `s${this.next++}`
    const inDialog = this.confirmed.has(leg) && (msg["cseq-method"] ?? msg.method) !== "CANCEL"
    const confirms = inDialog && msg.method === "ACK" && this.ackOwed.delete(leg)
    const after = op === "send" ? this.awaited : []
    if (op === "send") this.awaited = []
    this.nodes.push({
      id,
      leg,
      op,
      ...(timing.early === undefined ? {} : { early: timing.early }),
      ...(inDialog ? { in_dialog: true } : {}),
      ...(confirms ? { confirms_dialog: true } : {}),
      ...(after.length > 0 ? { after } : {}),
      ...fields,
      msg,
      delay: {
        ms: timing.ms ?? 0,
        from: Tokens.anchorToken(timing.from === undefined ? { _tag: "trigger" } : { _tag: "step", step: timing.from }),
        compressible: true,
        timer_linked: false
      }
    })
    if (isInvite2xx(msg) && !this.confirmed.has(leg)) {
      this.confirmed.add(leg)
      this.ackOwed.add(leg)
    }
    return id
  }
}
