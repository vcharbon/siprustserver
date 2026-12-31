/**
 * What became of the connections of the parties of a run that are over TCP or
 * TLS, as the batch process states it in its end and gates lines (`batch.ts`),
 * and the lines a reader of the run's result is told.
 */
import * as Schema from "effect/Schema"

/** One end of a connection that a party opened to the system. */
export const Loss = Schema.Struct({
  party: Schema.String,
  to: Schema.String,
  atMs: Schema.Number,
  /** How long after it the party had one there again; null where it had not yet. */
  againAfterMs: Schema.NullOr(Schema.Number)
})
export interface Loss extends Schema.Schema.Type<typeof Loss> {}

/** The connections since the process stands. */
export const Report = Schema.Struct({
  opened: Schema.Number,
  lost: Schema.Array(Loss),
  /** How many times the system tried to connect to a party that does not listen. */
  refused: Schema.Number
})
export interface Report extends Schema.Schema.Type<typeof Report> {}

/** A {@link Report}, or why the process could not write the story of its connections. */
export const Told = Schema.Union([Report, Schema.Struct({ unwritten: Schema.String })])
export type Told = Schema.Schema.Type<typeof Told>

/** What `told` says beyond `before`, what the same process said of an earlier run; as it is where it said nothing. */
export const since = (told: Told, before: Told | undefined): Told =>
  "unwritten" in told || before === undefined || "unwritten" in before
    ? told
    : { opened: told.opened - before.opened, lost: told.lost.slice(before.lost.length), refused: told.refused - before.refused }

/** The lines that tell a reader of a run what went wrong with its connections; none where each stayed up and none was refused. */
export const linesOf = (told: Told | undefined): ReadonlyArray<string> => {
  if (told === undefined) return []
  if ("unwritten" in told) return [`what became of the connections is not known: ${told.unwritten}`]
  const lost = told.lost.map(({ againAfterMs, party, to }) =>
    `the connection of ${party} to ${to} was lost, and ${againAfterMs === null ? "did not open again" : `opened again after ${againAfterMs} ms`}`)
  const times = told.refused === 1 ? "once" : `${told.refused} times`
  return told.refused === 0 ? lost : [...lost, `the system tried ${times} to connect to a party that does not listen: each attempt was refused`]
}

export * as Connections from "./connections.js"
