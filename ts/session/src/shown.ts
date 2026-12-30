/** Values as an agent reads them, and the limit of an answer's text. */
import * as Effect from "effect/Effect"
import * as Exit from "effect/Exit"
import { inspect } from "node:util"
import type { RejectedError } from "./answer.ts"
import { type BoundedText, KEPT } from "./bounded-text.ts"
import { type Frames, withAgentFrames } from "./frames.ts"

/** The characters an answer holds at most (ADR-0092 item 18). */
export const LIMIT = 20_000

/** `value` as text: a string as it is, an object in its own short form where it states one (`util.inspect.custom`), an error with the agent's `frames`. */
export const shown = (value: unknown, frames: Frames): string => {
  if (typeof value === "string") return value
  if (Effect.isEffect(value) && !Exit.isExit(value) && !(value instanceof Error)) return "(an Effect that has not run: write `yield*` before it)"
  return withAgentFrames(inspect(value, { depth: 4, breakLength: 120, compact: 3, maxArrayLength: 100, maxStringLength: 2_000 }), frames)
}

const shownCount = (count: number): string => count.toLocaleString("en-US")

const note = (cut: number, rest: string): string => `\n... ${shownCount(cut)} characters cut. ${rest}`

const clipped = (text: string, limit: number, rest: string): string =>
  text.length <= limit ? text : text.slice(0, limit) + note(text.length - limit, rest)

/**
 * `printed` and `text` cut to {@link LIMIT} together, each cut said where it
 * is made: the text keeps half of it at least. `from` is the call that printed.
 */
export const limited = (printed: BoundedText, text: string, from: { readonly call: string; readonly session: string }) => {
  const forText = Math.min(text.length, Math.max(LIMIT / 2, LIMIT - printed.length))
  const forPrinted = Math.min(printed.length, LIMIT - forText)
  const cut = text.length - forText + printed.length - forPrinted
  const rest = `With run_code in session ${from.session}, \`print(output("${from.call}").slice(${forPrinted}))\` goes on from here.`
  const lost = printed.leftOut === 0 ? "" : ` The session keeps the first and the last ${shownCount(KEPT)} characters: to keep all that a command writes, redirect it to a file.`
  return {
    printed: forPrinted === printed.length ? printed.toString() : printed.toString().slice(0, forPrinted) + note(printed.length - forPrinted, rest + lost),
    text: clipped(text, forText, "Print a part of it, `print(x.y)` or `print(x.slice(0, 20))`."),
    ...(cut === 0 ? {} : { cut })
  }
}

/** `errors` with their messages cut to {@link LIMIT} together: the first ones whole, the one that passes it cut, the others left out. */
export const limitedErrors = (errors: ReadonlyArray<RejectedError>) => {
  const kept: Array<RejectedError> = []
  let left = LIMIT
  for (const error of errors) {
    if (left <= 0) break
    kept.push({ ...error, message: clipped(error.message, left, "Correct the errors above first.") })
    left -= error.message.length
  }
  return { errors: kept, ...(left < 0 ? { cut: errors.reduce((sum, { message }) => sum + message.length, -LIMIT) } : {}) }
}
