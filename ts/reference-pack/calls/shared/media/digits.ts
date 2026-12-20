/**
 * Telephone events across a change (RFC 4733): the caller dials digits before and after its source,
 * its port or its numbering changes, and the called party hears each one, as the digit it is.
 */
import type { CompiledCell } from "@sip/rig"
import { type Digit, MediaCall, numberOf, type System, type Talking } from "./kit.ts"

const TALK_MS = 1200

/** Two digits of one talk. */
const digits = (first: number, second: number): ReadonlyArray<Digit> => [
  { atMs: 200, digit: first },
  { atMs: 700, digit: second }
]

/** A call whose caller dials 1 5, changes as `change` states, and dials 9 and the pound key. */
const dialled = (system: System, n: number, title: string, note: string, change: Omit<Talking, "ms">): CompiledCell.CompiledCell => {
  const call = new MediaCall(system, numberOf(n), true)
  const { answered, acked } = call.connect()
  call.says("A", answered).talk({ ms: TALK_MS, digits: digits(1, 5) }).talk({ ms: TALK_MS, digits: digits(9, 11), ...change })
  call.says("B", acked).talk({ ms: 2 * TALK_MS })
  call.hangUp(acked, 2 * TALK_MS + 200)
  return call.cell({ title, note })
}

const acrossAMove = (system: System, n: number): CompiledCell.CompiledCell => {
  const call = new MediaCall(system, numberOf(n), true)
  const { answered, acked } = call.connect()
  const moved = call.reoffer({ from: answered, ms: TALK_MS + 40 }, { socket: "moved" })
  call.says("A", answered).talk({ ms: TALK_MS, digits: digits(1, 5) }).at(moved).talk({ ms: TALK_MS, digits: digits(9, 11), socket: "moved" })
  call.says("B", acked).talk({ ms: 2 * TALK_MS })
  call.hangUp(moved, TALK_MS + 200)
  return call.cell({ title: "digits across a move", note: "two digits before a move to another port, two after it", A: { sockets: ["moved"] } })
}

export const digitCases = (system: System): ReadonlyArray<CompiledCell.CompiledCell> => [
  dialled(system, 40, "four digits", "nothing changes: 1 5 9 #", {}),
  dialled(system, 41, "digits across a new source", "1 5 under one SSRC, 9 # under another", { source: "second" }),
  dialled(system, 42, "digits across a timestamp leap", "1 5, the timestamp leaps a minute, 9 #", { leap: { timestampMs: 60_000 }, marker: true }),
  acrossAMove(system, 43)
]
