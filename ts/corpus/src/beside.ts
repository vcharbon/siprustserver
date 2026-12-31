/**
 * The runs side by side on the box: each real-clock use of a lane states
 * itself in a file under the lock root, and reads the others' at its end to
 * name those that ran at the same time. Nobody waits on such a file: it is
 * what a red cell's reader is told of the box, never a lock.
 *
 * A run that ended leaves its file, its end stated, until no run that was
 * there at the time is left to read it; a file whose process died is given the
 * time it was found dead as its end, then swept the same way. A file that
 * cannot be written or read is a name missing from a note, never the run's
 * failure.
 */
import { Liveness } from "@sip/toolchain"
import * as Clock from "effect/Clock"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Option from "effect/Option"
import * as Schema from "effect/Schema"
import * as path from "node:path"
import { Roots } from "./deployment/index.js"

/** What a run states of itself: its process, what it is, its lane, and when it held it. */
const Statement = Schema.Struct({
  pid: Schema.Number,
  /** The process's start ticks, which tell it from a later one of the same pid. */
  ticks: Schema.optionalKey(Schema.String),
  what: Schema.String,
  lane: Schema.String,
  sinceMs: Schema.Number,
  untilMs: Schema.optionalKey(Schema.Number)
})
interface Statement extends Schema.Schema.Type<typeof Statement> {}

const Json = Schema.fromJsonString(Statement)

/** The directory of the statements under the lock root. */
export const DIR = "runs"

/** Tells one process's statements apart. */
let seq = 0

const write = (file: string, statement: Statement) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    yield* fs.makeDirectory(path.dirname(file), { recursive: true })
    const draft = `${file}.draft`
    yield* fs.writeFileString(draft, `${yield* Schema.encodeEffect(Json)(statement)}\n`)
    yield* fs.rename(draft, file)
  }).pipe(Effect.ignore)

/** Every statement of `dir` that reads, by file. */
const read = Effect.fn("Beside.read")(function*(dir: string) {
  const fs = yield* FileSystem.FileSystem
  const names = yield* fs.readDirectory(dir).pipe(Effect.orElseSucceed(() => [] as Array<string>))
  const found = yield* Effect.forEach(names.filter((name) => name.endsWith(".json")).sort(), (name) => {
    const file = path.join(dir, name)
    return fs.readFileString(file).pipe(
      Effect.flatMap(Schema.decodeUnknownEffect(Json)),
      Effect.map((statement) => ({ file, statement })),
      Effect.option
    )
  })
  return found.flatMap(Option.toArray)
})

const running = (statement: Statement) =>
  statement.untilMs !== undefined
    ? Effect.succeed(false)
    : Liveness.recordedAlive({ pid: statement.pid, ticks: statement.ticks })

/** The statements of `dir` nobody is left to read removed, and the end of each run found dead stated. */
const sweep = Effect.fn("Beside.sweep")(function*(dir: string, now: number) {
  const fs = yield* FileSystem.FileSystem
  const found = yield* read(dir)
  const live = yield* Effect.filter(found, (one) => running(one.statement))
  for (const one of found) {
    if (live.includes(one)) continue
    const until = one.statement.untilMs ?? now
    if (!live.some((other) => other.statement.sinceMs < until)) yield* Effect.ignore(fs.remove(one.file, { force: true }))
    else if (one.statement.untilMs === undefined) yield* write(one.file, { ...one.statement, untilMs: until })
  }
})

const named = (one: Statement): string =>
  `${one.what} on ${one.lane}, pid ${one.pid}, since ${new Date(one.sinceMs).toISOString()}`

/**
 * This run, `what` on `lane`, stated for the caller's scope. Answers how to
 * read, at any time of it, the runs that were there since it began.
 */
export const stated = (what: string, lane: string) =>
  Effect.gen(function*() {
    const root = yield* Effect.flatMap(Roots.Service, (roots) => roots.locks)
    const context = yield* Effect.context<FileSystem.FileSystem>()
    const dir = path.join(root, DIR)
    const file = path.join(dir, `${process.pid}.${++seq}.json`)
    yield* sweep(dir, yield* Clock.currentTimeMillis)
    const ticks = yield* Liveness.ticksOf(process.pid)
    const mine: Statement = {
      pid: process.pid,
      ...(ticks === undefined ? {} : { ticks }),
      what,
      lane,
      sinceMs: yield* Clock.currentTimeMillis
    }
    yield* Effect.acquireRelease(
      write(file, mine),
      () => Effect.flatMap(Clock.currentTimeMillis, (untilMs) => write(file, { ...mine, untilMs }))
    )
    return read(dir).pipe(
      Effect.map((found) =>
        found
          .filter((one) => one.file !== file && (one.statement.untilMs ?? Infinity) > mine.sinceMs)
          .map((one) => named(one.statement))
      ),
      Effect.provideContext(context)
    )
  })
