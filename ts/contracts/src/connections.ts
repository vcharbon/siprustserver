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

/** A connection a party keeps that is not open as the process tells it, and why. */
export const NotOpen = Schema.Struct({ party: Schema.String, to: Schema.String, why: Schema.String })
export interface NotOpen extends Schema.Schema.Type<typeof NotOpen> {}

/** The connections since the process stands. */
export const Report = Schema.Struct({
  opened: Schema.Number,
  lost: Schema.Array(Loss),
  /** How many times the system tried to connect to a party that does not listen. */
  refused: Schema.Number,
  /** Those not open now, whichever run lost them; absent where each is. */
  notOpen: Schema.optionalKey(Schema.Array(NotOpen)),
  /** How many events of connections the system opened are not written down; absent where all are. */
  leftOut: Schema.optionalKey(Schema.Number),
  /** How many connections the system opened were closed for a limit of this side; absent where none was. */
  turnedAway: Schema.optionalKey(Schema.Number)
})
export interface Report extends Schema.Schema.Type<typeof Report> {}

/** A {@link Report}, or why the process could not write the story of its connections. */
export const Told = Schema.Union([Report, Schema.Struct({ unwritten: Schema.String })])
export type Told = Schema.Schema.Type<typeof Told>

/** `name` as the count `now` beyond `before`; no key where there is none. */
const more = (name: "leftOut" | "turnedAway", now = 0, before = 0) => (now > before ? { [name]: now - before } : {})

/** What `told` says beyond `before`, what the same process said of an earlier run, beside the connections not open now; as it is where it said nothing. */
export const since = (told: Told, before: Told | undefined): Told =>
  "unwritten" in told || before === undefined || "unwritten" in before
    ? told
    : {
      opened: told.opened - before.opened,
      lost: told.lost.slice(before.lost.length),
      refused: told.refused - before.refused,
      ...(told.notOpen === undefined ? {} : { notOpen: told.notOpen }),
      ...more("leftOut", told.leftOut, before.leftOut),
      ...more("turnedAway", told.turnedAway, before.turnedAway)
    }

const isOf = ({ party, to }: NotOpen) => (one: Loss): boolean => one.party === party && one.to === to && one.againAfterMs === null

/** The lines that tell a reader of a run what went wrong with its connections; none where each stayed up and none was refused. */
export const linesOf = (told: Told | undefined): ReadonlyArray<string> => {
  if (told === undefined) return []
  if ("unwritten" in told) return [`what became of the connections is not known: ${told.unwritten}`]
  const { leftOut = 0, lost, notOpen = [], refused, turnedAway = 0 } = told
  const ended = lost.map((one) => {
    const why = notOpen.find((down) => isOf(down)(one))?.why
    const again = one.againAfterMs === null ? `did not open again${why === undefined ? "" : `: ${why}`}` : `opened again after ${one.againAfterMs} ms`
    return `the connection of ${one.party} to ${one.to} was lost, and ${again}`
  })
  const down = notOpen.filter((one) => !lost.some(isOf(one))).map(({ party, to, why }) => `the connection of ${party} to ${to} is not open: ${why}`)
  const times = refused === 1 ? "once" : `${refused} times`
  const plural = (count: number, what: string): string => `${count} ${what}${count === 1 ? "" : "s"}`
  return [
    ...ended,
    ...down,
    ...(refused === 0 ? [] : [`the system tried ${times} to connect to a party that does not listen: each attempt was refused`]),
    ...(leftOut === 0 ? [] : [`${plural(leftOut, "event")} of the connections the system opened are not written down`]),
    ...(turnedAway === 0
      ? []
      : [`siprig closed ${plural(turnedAway, "connection")} the system opened, for a limit of its own: a message lost with them is no fault of the system`])
  ]
}

export * as Connections from "./connections.js"
