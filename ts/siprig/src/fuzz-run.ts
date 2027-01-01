/** What the directory of a fuzz run holds: how many calls are over, and once `callfuzz-out judge` read it, the ways they failed. */
import type { Connections } from "@sip/contracts"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Option from "effect/Option"
import * as Schema from "effect/Schema"
import * as path from "node:path"

const Verdict = Schema.Struct({
  placed: Schema.Number,
  failed: Schema.Number,
  error: Schema.NullOr(Schema.String),
  signatures: Schema.Array(Schema.Struct({
    sig: Schema.String,
    check: Schema.String,
    clause: Schema.NullOr(Schema.String),
    rule: Schema.NullOr(Schema.String),
    step: Schema.NullOr(Schema.String),
    calls: Schema.Number
  }))
})

const Finding = Schema.Struct({
  sig: Schema.String,
  seed: Schema.String,
  call_id: Schema.optionalKey(Schema.NullOr(Schema.String)),
  expected: Schema.optionalKey(Schema.NullOr(Schema.String)),
  observed: Schema.optionalKey(Schema.NullOr(Schema.String)),
  draw: Schema.optionalKey(Schema.NullOr(Schema.String))
})

const decoded = Schema.decodeEffect(Schema.fromJsonString(Finding))

/** One way the calls of a run failed. */
export interface Signature {
  readonly signature: string
  /** The calls that failed so. */
  readonly count: number
  /** The seed of the first of them. */
  readonly seed: string
  /** What failed, in one line. */
  readonly line: string
  /** What the first call was drawn as. */
  readonly draw: string
}

export interface Judged {
  readonly placed: number
  readonly failed: number
  /** The most frequent first. */
  readonly signatures: ReadonlyArray<Signature>
}

const VERDICT = "verdict.json"

/** Whether the run in `dir` is judged. */
export const isJudged = (dir: string) => Effect.flatMap(FileSystem.FileSystem, (fs) => fs.exists(path.join(dir, VERDICT))).pipe(Effect.orElseSucceed(() => false))

/**
 * The run in `dir` as judged, its calls told apart by `by`: the judge's own
 * counts, by seed, hold for a run that draws each call once, and those by
 * Call-ID for one that places the call of a seed several times.
 */
export const judged = Effect.fn("FuzzRun.judged")(function*(dir: string, by: "seed" | "call-id" = "seed") {
  const fs = yield* FileSystem.FileSystem
  const verdict = yield* Effect.flatMap(fs.readFileString(path.join(dir, VERDICT)), Schema.decodeEffect(Schema.fromJsonString(Verdict)))
  const lines = (yield* fs.readFileString(path.join(dir, "findings.jsonl"))).split("\n").filter((line) => line !== "")
  const findings = yield* Effect.forEach(lines, (line) => decoded(line))
  const callsOf = (some: typeof findings): number => new Set(some.map((one) => one.call_id ?? one.seed)).size
  const signatures = verdict.signatures.flatMap(({ calls, check, clause, rule, sig, step }): ReadonlyArray<Signature> => {
    const those = findings.filter((one) => one.sig === sig)
    const [first] = those
    if (first === undefined) return []
    const what = [check, clause, rule, step].filter((word) => word !== null && word !== "").join(" ")
    const seen = [["expected", first.expected], ["observed", first.observed]].flatMap(([word, text]) => (text ? [`${word} ${text}`] : []))
    return [{ signature: sig, count: by === "seed" ? calls : callsOf(those), seed: first.seed, line: [what, seen.join(", ")].filter((part) => part !== "").join(": "), draw: first.draw ?? "" }]
  })
  return {
    placed: verdict.placed,
    failed: by === "seed" ? verdict.failed : callsOf(findings),
    signatures: signatures.sort((one, other) => other.count - one.count)
  } satisfies Judged
})

const ENDS = Schema.Literals(["closed", "broken", "dropped"])
const isEnd = Schema.is(ENDS)
const Event = Schema.Struct({ atMs: Schema.Number, party: Schema.String, isOwn: Schema.Boolean, to: Schema.String, happened: Schema.String, why: Schema.optionalKey(Schema.String) })
const eventOf = Schema.decodeUnknownOption(Schema.fromJsonString(Event))

/** The last line of a log that leaves events out, or whose generator closed or could not take a connection: the counts of the whole run. Without one, the events tell all. */
const Counted = Schema.Struct({
  leftOut: Schema.Number,
  refused: Schema.optionalKey(Schema.Number),
  turnedAway: Schema.optionalKey(Schema.Number),
  unsecured: Schema.optionalKey(Schema.Record(Schema.String, Schema.Number)),
  slow: Schema.optionalKey(Schema.Number),
  acceptFailures: Schema.optionalKey(Schema.Number)
})
const countedOf = Schema.decodeUnknownOption(Schema.fromJsonString(Counted))

/** Why siprig itself secures no connection: none of the system's making. */
const OWN_LIMITS: ReadonlySet<string> = new Set(["crowded", "fault"])

/** What became of the connections of the parties of the run in `dir`, off its `connections.jsonl`; `undefined` where it has none. */
export const connections = Effect.fn("FuzzRun.connections")(function*(dir: string) {
  const text = yield* (yield* FileSystem.FileSystem).readFileString(path.join(dir, "connections.jsonl"))
  const events = text.split("\n").flatMap((line) => Option.toArray(eventOf(line)))
  const own = events.filter(({ isOwn }) => isOwn)
  const lost = own.flatMap((end, at) => {
    if (!isEnd(end.happened)) return []
    const again = own.slice(at + 1).find((one) => one.happened === "opened" && one.party === end.party && one.to === end.to)
    return [{ party: end.party, to: end.to, atMs: end.atMs, ended: end.happened, againAfterMs: again === undefined ? null : again.atMs - end.atMs }]
  })
  const [counted] = text.split("\n").flatMap((line) => Option.toArray(countedOf(line)))
  const refused = counted?.refused ?? events.filter(({ happened }) => happened === "refused").length
  const notSecured: Record<string, number> = {}
  for (const { why } of events) if (why !== undefined && !OWN_LIMITS.has(why)) notSecured[why] = (notSecured[why] ?? 0) + 1
  const { slow: late = 0, ...others } = notSecured
  const { slow, unsecured } = counted === undefined ? { slow: late, unsecured: others } : { slow: counted.slow ?? 0, unsecured: counted.unsecured ?? {} }
  return {
    opened: own.length - lost.length,
    lost,
    refused,
    ...(counted === undefined || counted.leftOut === 0 ? {} : { leftOut: counted.leftOut }),
    ...(counted?.turnedAway ? { turnedAway: counted.turnedAway } : {}),
    ...(Object.keys(unsecured).length === 0 ? {} : { unsecured }),
    ...(slow === 0 ? {} : { slow }),
    ...(counted?.acceptFailures ? { acceptFailures: counted.acceptFailures } : {})
  } satisfies Connections.Report
}, Effect.orElseSucceed(() => undefined))

const NEWLINE = 10

/** Reads how many calls of the run in `dir` are over, further at each call; none where the run has written nothing. */
export const counter = (dir: string) => {
  const file = path.join(dir, "call-outcomes.jsonl")
  let read = 0n
  let over = 0
  return Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    const { size } = yield* fs.stat(file)
    if (size === read) return over
    const handle = yield* fs.open(file)
    yield* handle.seek(read, "start")
    const bytes = new Uint8Array(Number(size - read))
    read += yield* handle.read(bytes)
    over += bytes.filter((byte) => byte === NEWLINE).length
    return over
  }).pipe(Effect.scoped, Effect.orElseSucceed(() => over))
}

export * as FuzzRun from "./fuzz-run.ts"
