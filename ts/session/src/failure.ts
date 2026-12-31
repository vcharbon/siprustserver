/** How a call that did not end well is told: its error, or the defect with the agent's own frames. */
import * as Cause from "effect/Cause"
import { inspect } from "node:util"
import type { FailedError } from "./answer.ts"
import { type Frames, framesOf } from "./frames.ts"

const stringIn = (value: unknown, key: string): string | undefined => {
  const found = typeof value === "object" && value !== null ? (value as Record<string, unknown>)[key] : undefined
  return typeof found === "string" && found !== "" ? found : undefined
}

const tagOf = (error: unknown): string => stringIn(error, "_tag") ?? stringIn(error, "name") ?? typeof error

/** The fields of an error that states no message, its tag, its cause and what marks its class left out. */
const fieldsOf = (error: object): Readonly<Record<string, unknown>> =>
  Object.fromEntries(Object.entries(error).filter(([key, value]) => value !== undefined && !/^(_tag|name|stack|cause|~.*)$/.test(key)))

const ownMessageOf = (error: unknown): string => {
  if (typeof error !== "object" || error === null) return String(error)
  const stated = stringIn(error, "message")
  if (stated !== undefined) return stated
  const fields = fieldsOf(error)
  return Object.keys(fields).length === 0 ? tagOf(error) : inspect(fields, { depth: 3, breakLength: 100 })
}

/** The message of `error`, then that of each cause it leads to, one the message before it already states left out. */
const messageOf = (error: unknown): string => {
  const told = [ownMessageOf(error)]
  const seen = new Set<unknown>()
  let at = error
  while (typeof at === "object" && at !== null && "cause" in at && at.cause !== undefined && !seen.has(at)) {
    seen.add(at)
    at = at.cause
    const message = ownMessageOf(at)
    if (!told.at(-1)!.includes(message)) told.push(`  caused by: ${message}`)
  }
  return told.join("\n")
}

const nextOf = (error: unknown) => {
  const next = stringIn(error, "next")
  return next === undefined ? {} : { next }
}

/** Where the result so far of the stopped call `id` is read. */
export const resultOf = (id: string): string => `\`wait("${id}")\` has its result`

/** The error of `cause`, which ended `call`; `left` holds the results so far of what a stop cut short. */
export const failureOf = (cause: Cause.Cause<unknown>, call: { readonly id: string; readonly stopped: boolean; readonly left: ReadonlyArray<unknown> }, frames: Frames): FailedError => {
  const fail = cause.reasons.find(Cause.isFailReason)
  if (fail !== undefined) return { tag: tagOf(fail.error), message: messageOf(fail.error), defect: false, ...nextOf(fail.error) }
  const die = cause.reasons.find(Cause.isDieReason)
  if (die === undefined) {
    return call.stopped
      ? { tag: "Stopped", message: `${call.id} was stopped`, defect: false, ...(call.left.length === 0 ? {} : { next: resultOf(call.id) }) }
      : { tag: "Interrupted", message: "a fiber the code waited for was interrupted", defect: false }
  }
  const { defect } = die
  const at = defect instanceof Error ? framesOf(defect, frames) : []
  return { tag: tagOf(defect), message: [messageOf(defect), ...at].join("\n"), defect: true, ...nextOf(defect) }
}
