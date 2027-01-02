/**
 * What a command says where its store does not open: one line naming the
 * address tried, never its password, and where that address is set.
 */
import * as Client from "@sip/store/client"
import { isSqlError } from "effect/unstable/sql/SqlError"
import type { Applied } from "./host-env.js"

/** The variable naming the store's database. */
const VARIABLE = "DATABASE_URL"

/** Where the store's address is set: the exported variable, the file that set it, or nowhere. */
const setBy = (env: NodeJS.ProcessEnv, applied: ReadonlyArray<Applied>): string => {
  const from = applied.find((one) => one.set.includes(VARIABLE))
  if (from !== undefined) return `set by ${from.named?.[VARIABLE] ?? VARIABLE} of ${from.file}`
  return env[VARIABLE] === undefined ? `the default, ${VARIABLE} being unset` : `set by ${VARIABLE}`
}

/**
 * The line for `error`, and the exit code it ends on: 2 where nothing answered
 * at the store's address, 1 where a server did and refused. Undefined where
 * `error` is not the store failing to open.
 */
export const unopened = (
  error: unknown,
  defaultUrl: string,
  applied: ReadonlyArray<Applied>,
  env: NodeJS.ProcessEnv = process.env
): { readonly line: string; readonly exit: number } | undefined => {
  const failure = isSqlError(error) ? Client.connectFailure(error) : undefined
  if (failure === undefined) return undefined
  const at = `${Client.addressOf(env[VARIABLE] ?? defaultUrl)}; the address is ${setBy(env, applied)}`
  return failure.answered
    ? { line: `the store refused the connection: ${failure.said}: ${at}`, exit: 1 }
    : { line: `the store does not answer (${failure.said}): ${at}`, exit: 2 }
}
