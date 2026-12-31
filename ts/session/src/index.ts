/**
 * **@sip/session**: TypeScript that an agent runs a snippet at a time, each
 * checked before it runs, its variables kept under their types for the next
 * (ADR-0092 items 2 to 6 and 18).
 *
 * A session is a detached process (`session-main.ts`) that serves an evaluator
 * (`evaluator.ts`) on a unix socket in the session's directory.
 * `SessionClient` opens, calls and stops one from any process. A
 * `SessionModule` gives a session its functions: `general.ts` is the one every
 * session has, and the package knows nothing of what the others do.
 */
export * from "./answer.ts"
export { type OpenOptions, SessionClient } from "./session-client.ts"
export { type SessionRecord } from "./session-directory.ts"
export * from "./session-errors.ts"
export * from "./session-module.ts"
