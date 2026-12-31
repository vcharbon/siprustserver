/** The process's console as the output of the calls: what code prints, wherever it is written, is told by the call that runs it. */
import * as Effect from "effect/Effect"
import { format } from "node:util"

const METHODS = ["log", "info", "warn", "error", "debug"] as const

const isObject = (value: unknown): boolean => typeof value === "object" && value !== null

/**
 * Gives each line printed on the console to `print` for the length of the
 * scope, one that shows an object as `inspected` gives it; a line `print`
 * refuses goes where it went.
 */
export const captured = (print: (line: string) => boolean, inspected: (text: string) => string) =>
  Effect.acquireRelease(
    Effect.sync(() => {
      const before = Object.fromEntries(METHODS.map((method) => [method, console[method]]))
      for (const method of METHODS) {
        const written = console[method]
        console[method] = (...values: ReadonlyArray<unknown>) => {
          const text = format(...values)
          if (!print(values.some(isObject) ? inspected(text) : text)) written(...values)
        }
      }
      return before
    }),
    (before) => Effect.sync(() => Object.assign(console, before))
  )
