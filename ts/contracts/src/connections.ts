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
  /** How it ended: the other end `closed` it, it was `broken` with no word of the other end, or siprig `dropped` it; absent where it is not known. */
  ended: Schema.optionalKey(Schema.Literals(["closed", "broken", "dropped"])),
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
  turnedAway: Schema.optionalKey(Schema.Number),
  /** How many connections the system opened were not secured, by reason, for no limit of this side; absent where none was. */
  unsecured: Schema.optionalKey(Schema.Record(Schema.String, Schema.Number)),
  /** How many connections the system opened were not secured in time, whichever side was slow; absent where none was. */
  slow: Schema.optionalKey(Schema.Number),
  /** How many times this side found no file descriptor to take a connection with; absent where none was. */
  acceptFailures: Schema.optionalKey(Schema.Number)
})
export interface Report extends Schema.Schema.Type<typeof Report> {}

/** A {@link Report}, or why the process could not write the story of its connections. */
export const Told = Schema.Union([Report, Schema.Struct({ unwritten: Schema.String })])
export type Told = Schema.Schema.Type<typeof Told>

/** `name` as the count `now` beyond `before`; no key where there is none. */
const more = (name: "leftOut" | "turnedAway" | "slow" | "acceptFailures", now = 0, before = 0) => (now > before ? { [name]: now - before } : {})

/** The counts by reason `now` beyond `before`; no key where there is none. */
const moreUnsecured = (now: Report["unsecured"] = {}, before: Report["unsecured"] = {}): Pick<Report, "unsecured"> => {
  const beyond = Object.entries(now).map(([why, count]) => [why, count - (before[why] ?? 0)] as const).filter(([, count]) => count > 0)
  return beyond.length === 0 ? {} : { unsecured: Object.fromEntries(beyond) }
}

const ENDED = { closed: "was closed by the other end", broken: "broke", dropped: "was let go by siprig" }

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
      ...more("turnedAway", told.turnedAway, before.turnedAway),
      ...moreUnsecured(told.unsecured, before.unsecured),
      ...more("slow", told.slow, before.slow),
      ...more("acceptFailures", told.acceptFailures, before.acceptFailures)
    }

const isOf = ({ party, to }: NotOpen) => (one: Loss): boolean => one.party === party && one.to === to && one.againAfterMs === null

/** The lines that tell a reader of a run what went wrong with its connections; none where each stayed up and none was refused. */
export const linesOf = (told: Told | undefined): ReadonlyArray<string> => {
  if (told === undefined) return []
  if ("unwritten" in told) return [`what became of the connections is not known: ${told.unwritten}`]
  const { acceptFailures = 0, leftOut = 0, lost, notOpen = [], refused, slow = 0, turnedAway = 0, unsecured = {} } = told
  const ended = lost.map((one) => {
    const why = notOpen.find((down) => isOf(down)(one))?.why
    const again = one.againAfterMs === null ? `did not open again${why === undefined ? "" : `: ${why}`}` : `opened again after ${one.againAfterMs} ms`
    return `the connection of ${one.party} to ${one.to} ${one.ended === undefined ? "was lost" : ENDED[one.ended]}, and ${again}`
  })
  const down = notOpen.filter((one) => !lost.some(isOf(one))).map(({ party, to, why }) => `the connection of ${party} to ${to} is not open: ${why}`)
  const times = (count: number): string => (count === 1 ? "once" : `${count} times`)
  const reasons = Object.entries(unsecured)
  const handshakes = reasons.reduce((sum, [, count]) => sum + count, 0)
  const plural = (count: number, what: string): string => `${count} ${what}${count === 1 ? "" : "s"}`
  const notSecured = (count: number): string => `${plural(count, "connection")} the system opened ${count === 1 ? "was" : "were"} not secured`
  return [
    ...ended,
    ...down,
    ...(refused === 0 ? [] : [`the system tried ${times(refused)} to connect to a party that does not listen: each attempt was refused`]),
    ...(handshakes === 0
      ? []
      : [`${notSecured(handshakes)}: ${reasons.map(([why, count]) => `${why} ${count}`).join(", ")}`]),
    ...(slow === 0 ? [] : [`${notSecured(slow)} in time: which side was slow is not known`]),
    ...(leftOut === 0 ? [] : [`${plural(leftOut, "event")} of the connections the system opened are not written down`]),
    ...(turnedAway === 0
      ? []
      : [`siprig closed ${plural(turnedAway, "connection")} the system opened, for a limit of its own: a message lost with them is no fault of the system`]),
    ...(acceptFailures === 0
      ? []
      : [`siprig tried ${times(acceptFailures)} to take a connection with no file descriptor left: raise its limit of open files (ulimit -n)`])
  ]
}

export * as Connections from "./connections.js"
