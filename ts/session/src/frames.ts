/** Stack frames as an agent reads them: those of its own code alone, each at its place in the text the agent wrote. */
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { inWorkspace } from "./workspace-imports.ts"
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

/** The frame that `line` of a stack states, where it is the agent's. */
const agentFrame = (line: string, frames: Frames): string | undefined => {
  const place = placeIn(line, frames)
  if (place === undefined) return undefined
  const name = /^\s*at (?:async )?([\w$.]+) \(/.exec(line)?.[1]
  return name === undefined ? `at ${place}` : `at ${name} (${place})`
}

/** The frames of `error` that are the agent's: a call's at its id, line and column, a workspace file's at its path. */
export const framesOf = (error: Error, frames: Frames): ReadonlyArray<string> =>
  (error.stack ?? "").split("\n").flatMap((line) => {
    const frame = /^\s*at /.test(line) ? agentFrame(line, frames) : undefined
    return frame === undefined ? [] : [`  ${frame}`]
  }).slice(0, FRAMES_SHOWN)

/** A line of `util.inspect` that is a frame, or stands for frames it left out, and what the values around it close or open after it. */
const FRAME_LINE = /^(\s+)(?:at .*(?::\d+:\d+\)?|\((?:<anonymous>|native|index \d+)\))|\.\.\. \d+ lines matching cause stack trace \.\.\.)((?:\s[\]}{]+)*,?)$/

/** `text`, which `util.inspect` made, with the agent's frames alone. */
export const withAgentFrames = (text: string, frames: Frames): string => {
  const kept: Array<string> = []
  for (const line of text.split("\n")) {
    const [, indent, tail] = FRAME_LINE.exec(line) ?? []
    const frame = indent === undefined ? line : agentFrame(line, frames)
    if (frame === undefined) kept.push(`${kept.pop() ?? ""}${tail}`)
    else kept.push(indent === undefined ? line : `${indent}${frame}${tail}`)
  }
  return kept.join("\n")
}
