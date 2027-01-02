/**
 * A session's directory, `<sessions root>/mcp/<id>/`: its socket, its record
 * `session.json`, its log, the files of its detached start, the bundles of its
 * runs (`runs/`) and what its lanes wrote (`lanes/`). The record states which
 * process serves it, when it was last called, and why it closed. The process
 * alone writes the record; everyone reads it.
 */
import { Detached } from "@sip/toolchain/detached"
import { Liveness } from "@sip/toolchain/liveness"
import * as Clock from "effect/Clock"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Schema from "effect/Schema"
import { createHash, randomBytes } from "node:crypto"
import * as os from "node:os"
import * as path from "node:path"

const At = Schema.String

export const SessionRecord = Schema.Struct({
  id: Schema.String,
  /** The process that keeps the variables, and its start ticks. */
  pid: Schema.Number,
  ticks: Schema.optionalKey(Schema.String),
  workspace: Schema.String,
  opened: At,
  /** The last call: when, and the first line of its code. */
  lastCall: Schema.optionalKey(Schema.Struct({ at: At, code: Schema.String })),
  /** The lanes it holds. */
  lanes: Schema.Array(Schema.String),
  /** Set by a session that closed by itself or on a stop; a process that died left none. */
  closed: Schema.optionalKey(Schema.Struct({ at: At, why: Schema.String }))
})
export interface SessionRecord extends Schema.Schema.Type<typeof SessionRecord> {}

const RecordFile = Schema.fromJsonString(SessionRecord)

const parentOf = (root: string): string => path.join(root, "mcp")

export const directoryOf = (root: string, id: string): string => path.join(parentOf(root), id)

/** The bytes a unix socket's path holds, its closing zero left out. */
const SOCKET_PATH_MAX = 107

/** The socket of the session under `directory`: in it, or in the system's temporary directory where that path would be too long for one. */
export const socketOf = (directory: string): string => {
  const own = path.join(directory, "socket")
  return Buffer.byteLength(own) <= SOCKET_PATH_MAX ? own : path.join(os.tmpdir(), `session-${createHash("sha256").update(directory).digest("hex").slice(0, 16)}.socket`)
}

const recordOf = (directory: string): string => path.join(directory, "session.json")

export const now = Effect.map(Clock.currentTimeMillis, (at) => new Date(at).toISOString())

/** The record under `directory`; undefined where there is none to read. */
export const recorded = Effect.fn("SessionDirectory.recorded")(function*(directory: string) {
  const fs = yield* FileSystem.FileSystem
  return yield* fs.readFileString(recordOf(directory)).pipe(
    Effect.flatMap(Schema.decodeUnknownEffect(RecordFile)),
    Effect.orElseSucceed(() => undefined)
  )
})

/** `record` in place of the one under `directory`: a reader sees the one or the other, whole. */
export const write = Effect.fn("SessionDirectory.write")(function*(directory: string, record: SessionRecord) {
  const fs = yield* FileSystem.FileSystem
  const file = recordOf(directory)
  yield* fs.writeFileString(`${file}.tmp`, `${yield* Schema.encodeEffect(RecordFile)(record)}\n`)
  yield* fs.rename(`${file}.tmp`, file)
})

/** Whether the process of `record` still runs. */
export const alive = (record: SessionRecord) => Liveness.recordedAlive({ pid: record.pid, ticks: record.ticks })

/** An id no session of `root` has. */
export const freeId = Effect.fn("SessionDirectory.freeId")(function*(root: string) {
  const fs = yield* FileSystem.FileSystem
  for (;;) {
    const id = `s-${randomBytes(2).toString("hex")}`
    if (!(yield* fs.exists(directoryOf(root, id)))) return id
  }
}, Effect.orDie)

const KEPT_MS = 7 * 24 * 3_600_000

/** The names under the directory that holds the sessions of `root`. */
const idsOf = Effect.fn("SessionDirectory.idsOf")(function*(root: string) {
  const fs = yield* FileSystem.FileSystem
  return yield* fs.readDirectory(parentOf(root)).pipe(Effect.orElseSucceed(() => []))
})

/** The records of the sessions of `root`, the ended ones included. */
export const list = Effect.fn("SessionDirectory.list")(function*(root: string) {
  const records = yield* Effect.forEach(yield* idsOf(root), (id) => recorded(directoryOf(root, id)))
  return records.filter((record) => record !== undefined)
})

/** When the detached start under `directory` was made, where nothing of it still runs; undefined for any other directory. */
const abandoned = Effect.fn("SessionDirectory.abandoned")(function*(directory: string) {
  const fs = yield* FileSystem.FileSystem
  if (yield* Detached.running(directory)) return undefined
  return yield* fs.readFileString(path.join(directory, "started")).pipe(Effect.map((at) => Date.parse(at.trim())), Effect.orElseSucceed(() => undefined))
})

/** Removes the directories of the sessions of `root` that ended, or failed to open, more than 7 days ago. */
export const removeOld = Effect.fn("SessionDirectory.removeOld")(function*(root: string) {
  const fs = yield* FileSystem.FileSystem
  const before = (yield* Clock.currentTimeMillis) - KEPT_MS
  for (const id of yield* idsOf(root)) {
    const directory = directoryOf(root, id)
    const record = yield* recorded(directory)
    const ended = record === undefined
      ? yield* abandoned(directory)
      : (yield* alive(record))
      ? undefined
      : Date.parse(record.closed?.at ?? record.lastCall?.at ?? record.opened)
    if (ended === undefined || ended >= before) continue
    yield* fs.remove(socketOf(directory), { force: true })
    yield* fs.remove(directory, { recursive: true, force: true })
  }
}, Effect.orDie)

export * as SessionDirectory from "./session-directory.ts"
