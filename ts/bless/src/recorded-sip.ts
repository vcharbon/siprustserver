/**
 * A run's recording read as the SIP facts the leg-crossing rulings
 * (`./rfc-inherit-legs.ts`) weigh: per datagram its direction, call,
 * transaction, To tag and the RFC 3262 marks, in run-clock order. It reads
 * what crossed the wire and never validates: a fact the head does not state
 * is absent.
 */
import type { Bundle } from "@sip/contracts"
import { Wire } from "@sip/pipeline"

/** A PRACK's `RAck` (RFC 3262 §7.2), or `unreadable` where it will not parse. */
export type Rack = { readonly rseq: number; readonly cseq: number } | "unreadable"

/** One recorded datagram as the rulings read it. */
export interface RecordedSip {
  /** `out`: a document actor sent it; `in`: the system under test sent it to the actor. */
  readonly dir: Bundle.Dir
  /** The run clock, microseconds. */
  readonly at: number
  readonly callId: string
  /** A request's method, upper-cased. */
  readonly method?: string
  /** A response's status. */
  readonly status?: number
  /** The CSeq number; absent where unreadable. */
  readonly cseq?: number
  /** The CSeq method, upper-cased; empty where unreadable. */
  readonly cseqMethod: string
  /** The top Via's branch (RFC 3261 §8.1.1.7). */
  readonly branch?: string
  /** The To header's tag (RFC 3261 §19.3). */
  readonly toTag?: string
  /** A response carrying `Require: 100rel` and an `RSeq` (RFC 3262 §3): its `RSeq`. */
  readonly reliableRSeq?: number
  /** A request whose `Supported` or `Require` lists `100rel` (RFC 3262 §4). */
  readonly offers100rel: boolean
  /** A PRACK's `RAck`. */
  readonly rack?: Rack
}

/** Whether a header's comma list names the option tag `tag`. */
const lists = (values: ReadonlyArray<string>, tag: string): boolean =>
  values.some((v) => v.split(",").some((t) => t.trim().toLowerCase() === tag))

/** The `tag` parameter of a To value, read past its URI's closing bracket. */
const tagOf = (to: string | undefined): string | undefined => {
  if (to === undefined) return undefined
  const params = to.includes(">") ? to.slice(to.lastIndexOf(">")) : to
  return /;\s*tag=([^;\s,]+)/i.exec(params)?.[1]
}

const numberOf = (text: string | undefined): number | undefined =>
  text !== undefined && /^\d+$/.test(text.trim()) ? Number(text.trim()) : undefined

const rackOf = (value: string | undefined): Rack => {
  const m = /^\s*(\d+)\s+(\d+)\s+INVITE\s*$/i.exec(value ?? "")
  return m === null ? "unreadable" : { rseq: Number(m[1]), cseq: Number(m[2]) }
}

/** One datagram's facts; `undefined` where it states no start line or no Call-ID. */
export const recordedSipOf = (m: Bundle.RecordedMessage): RecordedSip | undefined => {
  const start = Wire.startLineOf(Wire.headText(m))
  const headers = Wire.headersInOrder(m)
  const values = (name: string) => Wire.headerValuesOf(headers, name)
  const callId = values("Call-ID")[0]?.trim()
  if (start === undefined || callId === undefined) return undefined
  const [cseq, cseqMethod = ""] = (values("CSeq")[0] ?? "").trim().split(/\s+/)
  const require = values("Require")
  const rseq = numberOf(values("RSeq")[0])
  const method = start.kind === "request" ? start.method : undefined
  const branch = /;\s*branch=([^;\s,]+)/i.exec(values("Via")[0]?.split(",")[0] ?? "")?.[1]
  const toTag = tagOf(values("To")[0])
  return {
    dir: m.dir,
    at: m.at_us,
    callId,
    ...(method === undefined ? {} : { method }),
    ...(start.kind === "response" ? { status: start.status } : {}),
    ...(numberOf(cseq) === undefined ? {} : { cseq: numberOf(cseq) }),
    cseqMethod: cseqMethod.toUpperCase(),
    ...(branch === undefined ? {} : { branch }),
    ...(toTag === undefined ? {} : { toTag }),
    ...(start.kind === "response" && lists(require, "100rel") && rseq !== undefined ? { reliableRSeq: rseq } : {}),
    offers100rel: start.kind === "request" && lists([...values("Supported"), ...require], "100rel"),
    ...(method === "PRACK" ? { rack: rackOf(values("RAck")[0]) } : {})
  }
}

/** The recording's datagrams as facts, in run-clock order. */
export const recordedSipsOf = (recording: ReadonlyArray<Bundle.RecordedMessage>): ReadonlyArray<RecordedSip> =>
  recording
    .map(recordedSipOf)
    .filter((s): s is RecordedSip => s !== undefined)
    .sort((a, b) => a.at - b.at)

/** Whether `s` answers an INVITE. */
export const answersInvite = (s: RecordedSip): boolean => s.status !== undefined && s.cseqMethod === "INVITE"

/**
 * The calls a document actor opened: those whose first INVITE an actor sent
 * (`out`), each a caller side of the system. Every other call the system
 * opened toward an actor.
 */
export const callerCallsOf = (sips: ReadonlyArray<RecordedSip>): ReadonlySet<string> => {
  const opener = new Map<string, Bundle.Dir>()
  for (const s of sips) if (s.method === "INVITE" && !opener.has(s.callId)) opener.set(s.callId, s.dir)
  return new Set([...opener].filter(([, dir]) => dir === "out").map(([call]) => call))
}
