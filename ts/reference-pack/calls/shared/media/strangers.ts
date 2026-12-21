/**
 * A stranger's RTP: a socket no description states sends its own audio to the port the system
 * stated to a party, before the party speaks or amid its talk. No one may hear it, and the system
 * must send it nothing (RFC 3550 §8, RFC 7362 §5: a relay that learns where to send from whoever
 * sends first can be made to send elsewhere).
 */
import type { CompiledCell } from "@sip/rig"
import { MediaCall, numberOf, type System } from "./kit.ts"

const TALK_MS = 2000

const visited = (system: System, n: number, title: string, note: string, when: { readonly party: number; readonly stranger: number }): CompiledCell.CompiledCell => {
  const call = new MediaCall(system, numberOf(n))
  const { answered, acked } = call.connect()
  call.says("A", answered, when.party).talk({ ms: TALK_MS })
  call.says("A", answered, when.stranger).talk({ ms: 1000, source: "stranger", socket: "stranger", heard: "nothing" })
  call.says("B", acked).talk({ ms: when.party + TALK_MS })
  call.hangUp(acked, when.party + TALK_MS + 200)
  return call.cell({ title, note, A: { strangers: ["stranger"] } })
}

export const strangerCases = (system: System): ReadonlyArray<CompiledCell.CompiledCell> => [
  visited(system, 70, "a stranger amid the talk", "a second of another source's RTP from another port, the party already talking", { party: 20, stranger: 600 }),
  visited(system, 71, "a stranger before the party", "the stranger's RTP reaches the system's port before the party's first packet", { party: 400, stranger: 20 })
]
