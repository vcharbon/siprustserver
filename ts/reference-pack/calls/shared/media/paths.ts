/**
 * The same plain call over a network that loses, holds back, repeats or translates (§12.3). What
 * the path loses the system never owed; what left the path it must relay. Behind a translator the
 * party states a private address where nothing listens, so it hears only a system that sends to
 * where the party's media comes from (RFC 4961, RFC 7362).
 */
import type { CompiledCell } from "@sip/rig"
import type { CasePath } from "../call.ts"
import { MediaCall, type MediaCell, numberOf, type System } from "./kit.ts"

const TALK_MS = 2000

/** Addresses of the host itself that nothing is bound at: what a translator's parties state. */
const PRIVATE = { A: "127.0.9.10", B: "127.0.9.11" } as const

type Hops = CasePath["hops"]

/** The steps a path's hops are timed from. */
interface Steps {
  readonly answered: string
  readonly acked: string
}

const over = (system: System, n: number, cell: MediaCell, legs: ReadonlyArray<"A" | "B">, hops: (steps: Steps) => Hops): CompiledCell.CompiledCell => {
  const call = new MediaCall(system, numberOf(n))
  const { answered, acked } = call.connect()
  call.says("A", answered).talk({ ms: TALK_MS })
  call.says("B", acked).talk({ ms: TALK_MS })
  call.hangUp(acked, TALK_MS + 300)
  return call.cell({ ...cell, paths: [{ legs, hops: hops({ answered, acked }) }] })
}

const caller = ["A"] as const

export const pathCases = (system: System): ReadonlyArray<CompiledCell.CompiledCell> => {
  const of = (n: number, title: string, note: string, hops: (steps: Steps) => Hops, legs: ReadonlyArray<"A" | "B"> = caller) =>
    over(system, n, { title, note }, legs, hops)
  const halfway = (step: string) => ({ step, after_us: 1_000_000 })
  return [
    of(80, "a lossy path", "a tenth of the caller's packets lost, three at a time", () => [{ kind: "loss", percent: 10, burst: 3 }]),
    of(81, "an outage", "nothing of the caller's leaves for 600 ms", ({ answered }) => [
      { kind: "outage", start: { step: answered, after_us: 700_000 }, lasts_us: 600_000 }
    ]),
    of(82, "a slow and uneven path", "each of the caller's packets 40 to 80 ms late, some overtaking others", () => [
      { kind: "delay", by_us: 40_000, jitter_us: 40_000 }
    ]),
    of(83, "repeated packets", "a fifth of the caller's packets sent twice", () => [{ kind: "duplicate", percent: 20 }]),
    of(84, "behind a translator", "the caller states a private address", () => [{ kind: "nat", private: { A: PRIVATE.A } }]),
    of(85, "behind a filtering translator that rebinds", "its public port changes in mid call, and only whom it sent to gets in", ({ answered }) => [
      { kind: "nat", private: { A: PRIVATE.A }, filtered: true, rebinds: [halfway(answered)] }
    ]),
    of(86, "two phones behind one translator", "both state private addresses and leave from one public address", () => [{ kind: "nat", private: { ...PRIVATE } }], [
      "A",
      "B"
    ]),
    of(87, "a lossy path behind a translator", "the hops in a row: a private address, then loss and jitter", () => [
      { kind: "nat", private: { A: PRIVATE.A } },
      { kind: "loss", percent: 5 },
      { kind: "delay", by_us: 20_000, jitter_us: 20_000 }
    ])
  ]
}
