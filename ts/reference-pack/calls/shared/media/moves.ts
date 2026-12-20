/**
 * The media's address moving within its session (RFC 3264 §8.3.1): a re-INVITE states another port
 * of the same host, and the party talks from there once it is accepted. What the other party says
 * must then arrive at the new port. The variants keep the source or change it, refuse the move,
 * leave the old port talking, or move nothing at all.
 */
import type { CompiledCell } from "@sip/rig"
import { type Leg, type Placed } from "../call.ts"
import { MediaCall, type MediaCell, numberOf, type Stated, type System } from "./kit.ts"

/** How long the call lasts before the re-INVITE, after it, and what a move may take. */
const BEFORE_MS = 1000
const AFTER_MS = 1200
const SETTLES_MS = 200

/** A name for the port a party moves to. */
const MOVED = "moved"

/** The name a case gives the port a party starts on. */
const OWN = "own"

/** The call of case `n` and where its re-INVITE leaves from. */
const opened = (system: System, n: number): { call: MediaCall; answered: string; acked: string; again: Placed } => {
  const call = new MediaCall(system, numberOf(n))
  const { answered, acked } = call.connect()
  return { call, answered, acked, again: { from: answered, ms: BEFORE_MS } }
}

/** The other leg talks until the move on any port, and after it on the new one. */
const followed = (call: MediaCall, to: Leg, start: string, moved: string): void => {
  call.says(to === "A" ? "B" : "A", start).talk({ ms: BEFORE_MS + 400 }).at(moved, SETTLES_MS).talk({ ms: AFTER_MS - SETTLES_MS, on: MOVED })
}

const move = (system: System, n: number, title: string, note: string, source?: string): CompiledCell.CompiledCell => {
  const { call, answered, acked, again } = opened(system, n)
  const moved = call.reoffer(again, { socket: MOVED })
  call.says("A", answered).talk({ ms: BEFORE_MS + 400 }).at(moved).talk({ ms: AFTER_MS, socket: MOVED, ...(source === undefined ? {} : { source }) })
  followed(call, "A", acked, moved)
  call.hangUp(moved, AFTER_MS + 200)
  return call.cell({ title, note, A: { sockets: [MOVED] } })
}

/** A re-INVITE stating `offers` on the same port, the caller going on in `source` after it. */
const reoffered = (system: System, n: number, cell: MediaCell, offers: Stated, source?: string): CompiledCell.CompiledCell => {
  const { call, answered, acked, again } = opened(system, n)
  const accepted = call.reoffer(again, offers)
  call.says("A", answered).talk({ ms: BEFORE_MS + 400 }).at(accepted).talk({ ms: AFTER_MS, ...(source === undefined ? {} : { source }) })
  call.says("B", acked).talk({ ms: BEFORE_MS + AFTER_MS })
  call.hangUp(accepted, AFTER_MS + 200)
  return call.cell(cell)
}

const oldPortGoesOn = (system: System, n: number): CompiledCell.CompiledCell => {
  const { call, answered, acked, again } = opened(system, n)
  const moved = call.reoffer(again, { socket: MOVED })
  call.says("A", answered).talk({ ms: BEFORE_MS + AFTER_MS, heard: "any" })
  call.saysBeside("A", moved).talk({ ms: AFTER_MS, socket: MOVED, source: "second" })
  followed(call, "A", acked, moved)
  call.hangUp(moved, AFTER_MS + 200)
  return call.cell({
    title: "a move, the old port still talking",
    note: "the caller talks from its new port while the old one goes on for a second",
    A: { sockets: [MOVED] }
  })
}

const heldThenMoved = (system: System, n: number): CompiledCell.CompiledCell => {
  const { call, answered, acked, again } = opened(system, n)
  const held = call.reoffer(again, { direction: "inactive" }, { direction: "inactive" })
  const resumed = call.reoffer({ from: held, ms: 600 }, { socket: MOVED })
  call.says("A", answered).talk({ ms: BEFORE_MS - 40 }).at(resumed).talk({ ms: AFTER_MS, socket: MOVED, source: "second" })
  call.says("B", acked).talk({ ms: BEFORE_MS - 60 }).at(resumed, SETTLES_MS).talk({ ms: AFTER_MS - SETTLES_MS, on: MOVED })
  call.hangUp(resumed, AFTER_MS + 200)
  return call.cell({
    title: "held, then resumed on another port",
    note: "an inactive re-INVITE, silence, and a resume stating another port under a new source",
    A: { sockets: [MOVED] }
  })
}

const calledPartyMoves = (system: System, n: number): CompiledCell.CompiledCell => {
  const { call, answered, acked } = opened(system, n)
  const moved = call.reoffer({ from: acked, ms: BEFORE_MS }, { socket: MOVED }, {}, "B")
  call.says("B", acked).talk({ ms: BEFORE_MS + 400 }).at(moved).talk({ ms: AFTER_MS, socket: MOVED })
  followed(call, "B", answered, moved)
  call.hangUp(moved, AFTER_MS + 200)
  return call.cell({ title: "the called party moves to another port", note: "its re-INVITE states another port", B: { sockets: [MOVED] } })
}

const moveRefused = (system: System, n: number): CompiledCell.CompiledCell => {
  const { call, answered, acked, again } = opened(system, n)
  const refused = call.refused(again, { socket: MOVED })
  call.says("A", answered).talk({ ms: BEFORE_MS + AFTER_MS })
  call.says("B", acked).talk({ ms: BEFORE_MS + AFTER_MS, on: OWN })
  call.hangUp(refused, AFTER_MS + 200)
  return call.cell({
    title: "a move refused",
    note: "the called party answers 488 and the session stays as it was: both talk on where they were",
    A: { sockets: [MOVED] }
  })
}

export const moveCases = (system: System): ReadonlyArray<CompiledCell.CompiledCell> => [
  reoffered(system, 20, { title: "a refresh", note: "a re-INVITE restating the session, the talk going on across it" }, {}),
  reoffered(system, 21, { title: "a new source at a re-INVITE", note: "the same port, another SSRC once the re-INVITE is accepted" }, {}, "second"),
  move(system, 22, "a move to another port", "the caller goes on under its SSRC from another port"),
  move(system, 23, "a move to another port, a new source", "the caller goes on under another SSRC from another port", "second"),
  oldPortGoesOn(system, 24),
  heldThenMoved(system, 25),
  calledPartyMoves(system, 26),
  ...(system.reinvites === "relayed" ? [moveRefused(system, 27)] : [])
]
