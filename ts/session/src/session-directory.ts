/**
 * A session's directory, `<sessions root>/mcp/<id>/` (ADR-0092 appendix §6),
 * and its record: which process serves it, when it was last called, and why it
 * closed. The process alone writes the record; everyone reads it.
 */
import { Liveness } from "@sip/toolchain/liveness"
import * as Clock from "effect/Clock"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Schema from "effect/Schema"
import { randomBytes } from "node:crypto"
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

export const socketOf = (directory: string): string => path.join(directory, "socket")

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
}, Effect.orDie)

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

/** The records of the sessions of `root`, the ended ones included. */
export const list = Effect.fn("SessionDirectory.list")(function*(root: string) {
  const fs = yield* FileSystem.FileSystem
  const ids = yield* fs.readDirectory(parentOf(root)).pipe(Effect.orElseSucceed(() => []))
  const records = yield* Effect.forEach(ids, (id) => recorded(directoryOf(root, id)))
  return records.filter((record) => record !== undefined)
})

/** Removes the directories of the sessions of `root` that ended more than 7 days ago. */
export const removeOld = Effect.fn("SessionDirectory.removeOld")(function*(root: string) {
  const fs = yield* FileSystem.FileSystem
  const before = (yield* Clock.currentTimeMillis) - KEPT_MS
  for (const record of yield* list(root)) {
    const ended = Date.parse(record.closed?.at ?? record.lastCall?.at ?? record.opened)
    if (ended < before && !(yield* alive(record))) yield* fs.remove(directoryOf(root, record.id), { recursive: true, force: true })
  }
}, Effect.orDie)

export * as SessionDirectory from "./session-directory.ts"
