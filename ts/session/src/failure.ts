/** How a call that did not end well is told: its error, or the defect with the agent's own frames. */
import * as Cause from "effect/Cause"
import { inspect } from "node:util"
import { fileURLToPath } from "node:url"
import * as path from "node:path"
import type { FailedError } from "./answer.ts"
import { inWorkspace } from "./session-files.ts"
import type { Position } from "./snippet.ts"

/** Where the frames of the agent's code lead. */
export interface Frames {
  readonly workspace: string
  readonly placeOf: (call: number, line: number, column: number) => Position | undefined
}

const FRAMES_SHOWN = 4

const CALL_FRAME = /session:r(\d+):(\d+):(\d+)/
const FILE_FRAME = /(file:\/\/[^\s)?]+|\/[^\s)?:]+)(?:\?[^\s):]*)?:(\d+):(\d+)/

const placeIn = (frame: string, frames: Frames): string | undefined => {
  const call = CALL_FRAME.exec(frame)
  if (call !== null) {
    const at = frames.placeOf(Number(call[1]), Number(call[2]), Number(call[3]))
    return at === undefined ? undefined : `r${call[1]}:${at.line}:${at.column}`
  }
  const file = FILE_FRAME.exec(frame)
  if (file === null) return undefined
  const name = file[1]!.startsWith("file:") ? fileURLToPath(file[1]!) : file[1]!
  return inWorkspace(frames.workspace, name) ? `${path.relative(frames.workspace, name)}:${file[2]}:${file[3]}` : undefined
}

/** The frames of `error` that are the agent's: a call's at its id, line and column, a workspace file's at its path. */
const framesOf = (error: Error, frames: Frames): ReadonlyArray<string> =>
  (error.stack ?? "").split("\n").flatMap((line) => {
    if (!/^\s*at /.test(line)) return []
    const place = placeIn(line, frames)
    if (place === undefined) return []
    const name = /^\s*at (?:async )?([\w$.]+) \(/.exec(line)?.[1]
    return [name === undefined ? `  at ${place}` : `  at ${name} (${place})`]
  }).slice(0, FRAMES_SHOWN)

const stringIn = (value: unknown, key: string): string | undefined => {
  const found = typeof value === "object" && value !== null ? (value as Record<string, unknown>)[key] : undefined
  return typeof found === "string" && found !== "" ? found : undefined
}

const tagOf = (error: unknown): string => stringIn(error, "_tag") ?? stringIn(error, "name") ?? typeof error

/** The fields of an error that states no message, its tag and what marks its class left out. */
const fieldsOf = (error: object): Readonly<Record<string, unknown>> =>
  Object.fromEntries(Object.entries(error).filter(([key, value]) => value !== undefined && !/^(_tag|name|stack|~.*)$/.test(key)))

const messageOf = (error: unknown): string => {
  if (typeof error !== "object" || error === null) return String(error)
  const stated = stringIn(error, "message")
  if (stated !== undefined) return stated
  const fields = fieldsOf(error)
  return Object.keys(fields).length === 0 ? tagOf(error) : inspect(fields, { depth: 3, breakLength: 100 })
}

const nextOf = (error: unknown) => {
  const next = stringIn(error, "next")
  return next === undefined ? {} : { next }
}

/** The error of `cause`; an interruption is the stop of the call `id`. */
export const failureOf = (cause: Cause.Cause<unknown>, id: string, frames: Frames): FailedError => {
  const fail = cause.reasons.find(Cause.isFailReason)
  if (fail !== undefined) return { tag: tagOf(fail.error), message: messageOf(fail.error), defect: false, ...nextOf(fail.error) }
  const die = cause.reasons.find(Cause.isDieReason)
  if (die === undefined) return { tag: "Stopped", message: `${id} was stopped`, defect: false }
  const { defect } = die
  const at = defect instanceof Error ? framesOf(defect, frames) : []
  return { tag: tagOf(defect), message: [messageOf(defect), ...at].join("\n"), defect: true, ...nextOf(defect) }
}
