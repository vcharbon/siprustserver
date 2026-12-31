/**
 * The BATCH PROTOCOL's wire formats: what a replay and a batch interpreter —
 * one long-lived process running every cell of a batch on a real lane — say
 * to each other, and what a real-lane cell leaves for a reader of the SUT's
 * own records.
 *
 * - The batch-spec the process is started on: the lane, its scratch and the
 *   one side-row directory of the batch; a lane's own wiring rides beside it.
 * - The lines: a run-spec path per line in; per line out one of `ready` (the
 *   process serves its lane), `calls` (how the calls of one running run-spec
 *   stand, at each change), `settled` (on a lane whose cells hold a window
 *   past their settle, one run-spec settled: the harness's pace counts it
 *   ended, its `cell` line still to come), `cell` (one run-spec ended, in the `replay
 *   <run-spec>` exit vocabulary), `end` (the batch's cleanup gate, once its
 *   input closed), `gates` (that gate read between two runs, asked on stdin
 *   by a `gates` line) and `inject` (a cell's run asks an inject, answered on
 *   stdin by an `injected` or `refused` line). A `hangup` line in stops the
 *   scripts of running cells, whose calls end before their `cell` lines. A
 *   JSON object carrying one of the keys out that does not decode is
 *   malformed, never talk; a line that is none of them is the process's own
 *   talk.
 * - The contexts report: what the gate read of the SUT's call contexts.
 * - The end's gates: each check the batch's end read, answered apart.
 * - `sut-join.json`: the Call-IDs a real-lane cell minted and the wall-clock
 *   window it drove the SUT in.
 *
 * TS-declared, the interpreter conforms; extra keys are ignored.
 */
import * as Schema from "effect/Schema"
import { Connections } from "./connections.js"

/** The batch-spec's own fields; a lane's wiring rides beside them. */
export const BatchSpec = Schema.Struct({
  lane: Schema.String,
  /** The batch's scratch. */
  work_dir: Schema.String,
  /** The one directory holding a side row for every case the batch's cells run. */
  ledger_dir: Schema.optional(Schema.String)
})
export interface BatchSpec extends Schema.Schema.Type<typeof BatchSpec> {}

/** A call context the SUT held after the batch and not before it. */
export const HeldContext = Schema.Struct({
  ref_id: Schema.String,
  /** The Call-IDs of the legs that name it. */
  call_ids: Schema.Array(Schema.String),
  /**
   * The bundle of every cell whose minted Call-ID it serves: one is the
   * context's cell, charged with it; none or several leave it the batch's.
   */
  cells: Schema.Array(Schema.String)
})
export interface HeldContext extends Schema.Schema.Type<typeof HeldContext> {}

/** What the batch's gate read of the SUT's call contexts. */
export const ContextsReport = Schema.Struct({
  /** The context store, `host:port`. */
  store: Schema.String,
  /** How many contexts it held before the batch's first cell. */
  before: Schema.optional(Schema.Number),
  /** How many it held once the batch ended. */
  after: Schema.optional(Schema.Number),
  held: Schema.Array(HeldContext),
  /** Why the store could not be read, where it could not. */
  unread: Schema.optional(Schema.String)
})
export interface ContextsReport extends Schema.Schema.Type<typeof ContextsReport> {}

/** One run-spec ended in the process. */
export const CellLine = Schema.Struct({
  spec: Schema.String,
  exit: Schema.Number,
  /** The one line stating the cell's verdict, cleanup and audit. */
  summary: Schema.String,
  /** What the cell wrote on stderr. */
  stderr: Schema.optional(Schema.String)
})
export interface CellLine extends Schema.Schema.Type<typeof CellLine> {}

/**
 * How the calls of one running run-spec stand from now on, as their callers
 * see them: `ringing` since a provisional above 100, `up` since a 2xx, `over`
 * since a failure final or a BYE. Of several calls it says the furthest: `up`
 * while one is. Progress alone: the verdict is the `cell` line's.
 */
export const CallsLine = Schema.Struct({
  spec: Schema.String,
  state: Schema.Literals(["ringing", "up", "over"])
})
export interface CallsLine extends Schema.Schema.Type<typeof CallsLine> {}

/** One run-spec settled in the process, its window running on: its verdict is its `cell` line's. */
export const SettledLine = Schema.Struct({
  spec: Schema.String
})
export interface SettledLine extends Schema.Schema.Type<typeof SettledLine> {}

/**
 * One check the batch's end read, answered apart: one verification line of
 * the batch. A failing gate's message is its finding.
 */
export const Gate = Schema.Struct({
  name: Schema.String,
  answer: Schema.Literals(["pass", "fail", "not-checkable", "not-checked"]),
  message: Schema.optional(Schema.String)
})
export interface Gate extends Schema.Schema.Type<typeof Gate> {}

/** The batch's gate, once its input closed. */
export const EndLine = Schema.Struct({
  /** What the SUT still held: the failing gates' findings; `null` where it let go of everything. */
  dirty: Schema.NullOr(Schema.String),
  contexts: Schema.optional(Schema.NullOr(ContextsReport)),
  /** Each gate the lane wires, in the order the end read them; absent where the process states none apart. */
  gates: Schema.optional(Schema.Array(Gate)),
  /** The connections of the parties over TCP or TLS since the process stands; absent where the lane has none. */
  connections: Schema.optional(Connections.Told)
})
export interface EndLine extends Schema.Schema.Type<typeof EndLine> {}

/** The end's gates read while the batch goes on, over the cells no earlier ask covered: the answer to the ask numbered `ask`. */
export const GatesLine = Schema.Struct({ ask: Schema.Number, ...EndLine.fields })
export interface GatesLine extends Schema.Schema.Type<typeof GatesLine> {}

/**
 * An inject one cell's run asks of the harness (`PCAP2TEST_PIVOT_V3.md`
 * §6.6): the process's own id of the ask, the cell's run-spec, the inject
 * node and its action, and the target the node states, where it states one.
 * What the node orders after it waits for the answer on stdin
 * ({@link injectedLine}, {@link refusedLine}), which echoes the ask's id, its
 * run-spec and node: an answer echoing another ask's id resolves nothing.
 */
export const InjectLine = Schema.Struct({
  ask: Schema.String,
  spec: Schema.String,
  node: Schema.String,
  action: Schema.String,
  target: Schema.optional(Schema.String)
})
export interface InjectLine extends Schema.Schema.Type<typeof InjectLine> {}

/** One line the process writes: exactly one of its keys is set. */
export const Line = Schema.Struct({
  ready: Schema.optional(Schema.Unknown),
  calls: Schema.optional(CallsLine),
  settled: Schema.optional(SettledLine),
  cell: Schema.optional(CellLine),
  end: Schema.optional(EndLine),
  gates: Schema.optional(GatesLine),
  inject: Schema.optional(InjectLine)
})
export interface Line extends Schema.Schema.Type<typeof Line> {}

/** What an answer echoes of the inject it answers. */
export type Asked = Pick<InjectLine, "ask" | "spec" | "node">

/** The stdin line answering `ask` done: what waits on its node proceeds. */
export const injectedLine = (ask: Asked): string => JSON.stringify({ injected: { ask: ask.ask, spec: ask.spec, node: ask.node } })

/** The stdin line refusing `ask` for `reason`: the cell's run fails at its node. */
export const refusedLine = (ask: Asked, reason: string): string =>
  JSON.stringify({ refused: { ask: ask.ask, spec: ask.spec, node: ask.node, reason } })

/** The stdin line hanging up the calls of the running cells `specs` names by their run-spec, of every one where absent. */
export const hangupLine = (specs?: ReadonlyArray<string>): string => JSON.stringify({ hangup: specs === undefined ? {} : { specs } })

/** The stdin line asking the gates under the number `ask`, which their {@link GatesLine} echoes. */
export const gatesLine = (ask: number): string => JSON.stringify({ gates: { ask } })

/** The keys that make a JSON object a protocol line. */
const KEYS = ["ready", "calls", "settled", "cell", "end", "gates", "inject"] as const

/**
 * How one line the process wrote reads: a protocol `line`; `malformed`, a JSON
 * object carrying a protocol key whose value does not decode, with the key,
 * the run-spec path it names where it names one and, for an `inject`, what an
 * answer echoes where its ask id, run-spec and node all read; or the
 * process's own `talk`.
 */
export type Read =
  | { readonly _tag: "line"; readonly line: Line }
  | {
    readonly _tag: "malformed"
    readonly key: (typeof KEYS)[number]
    readonly spec: string | undefined
    readonly asked: Asked | undefined
    readonly why: string
  }
  | { readonly _tag: "talk" }

/** What an answer to the malformed `inject` value `value` echoes, where its ask id, run-spec and node are strings. */
const askedOf = (value: unknown): Asked | undefined => {
  if (typeof value !== "object" || value === null) return undefined
  const { ask, spec, node } = value as { readonly ask?: unknown; readonly spec?: unknown; readonly node?: unknown }
  return typeof ask === "string" && typeof spec === "string" && typeof node === "string" ? { ask, spec, node } : undefined
}

/** `text` read as one line of the process's stdout. */
export const readLine = (text: string): Read => {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    return { _tag: "talk" }
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return { _tag: "talk" }
  const key = KEYS.find((name) => name in parsed)
  if (key === undefined) return { _tag: "talk" }
  const decoded = Schema.decodeUnknownResult(Line)(parsed)
  if (decoded._tag === "Success") return { _tag: "line", line: decoded.success }
  const value = (parsed as Partial<Record<(typeof KEYS)[number], { readonly spec?: unknown }>>)[key]
  const named = value?.spec
  return {
    _tag: "malformed",
    key,
    spec: typeof named === "string" ? named : undefined,
    asked: key === "inject" ? askedOf(value) : undefined,
    why: String(decoded.failure)
  }
}

/** The bundle file a real-lane cell states its join to the SUT's records in. */
export const SUT_JOIN_FILE = "sut-join.json"

/** What joins a real-lane cell to the SUT's own records. */
export const SutJoin = Schema.Struct({
  /** The Call-ID of every call the cell placed, in document order. */
  call_ids: Schema.Array(Schema.String),
  started_at_ms: Schema.Number,
  ended_at_ms: Schema.Number
})
export interface SutJoin extends Schema.Schema.Type<typeof SutJoin> {}

export const decodeSutJoinOption = Schema.decodeUnknownOption(SutJoin)
