/** How far a run has come on its lane, stated as its cells end, and what its calls wait for where the lane tells them apart by the number dialled. */
import * as Clock from "effect/Clock"
import * as Effect from "effect/Effect"
import * as path from "node:path"
import { type RunNumbers, waitedFor } from "./run-numbers.ts"
import type { Hears } from "./run-stand.ts"
import { RunTurns } from "./run-turns.ts"

export interface Followed {
  /** Cells at once. */
  readonly concurrency: number
  /** What each cell dials, by its id; none on a lane that tells its calls apart otherwise. */
  readonly dials: ReadonlyMap<string, RunTurns.Dial>
  /** Those the lane keeps for calls that failed. */
  readonly numbers: RunNumbers
}

/** A run on the lane `lane` followed: `progress` hears of each step, `notes` is what its result says of the waits. */
export const followed = (lane: string, { concurrency, dials, numbers }: Followed, progress: (line: string) => Effect.Effect<void>) => {
  const left = new Set<string>()
  const waited = new Set<string>()
  let total = 0
  let inTurn: string | undefined
  const numbersOf = (cell: string): ReadonlyArray<string> => {
    const number = dials.get(cell)?.number
    return number === undefined ? [] : [number]
  }

  const states = Effect.gen(function*() {
    const kept = numbers.keptOf([...left].flatMap(numbersOf), yield* Clock.currentTimeMillis)
    for (const number of kept) waited.add(number)
    yield* progress([
      `${total - left.size} of ${total} cases over on ${lane}`,
      ...(inTurn === undefined || left.size === 0 ? [] : [inTurn]),
      ...(kept.length === 0 ? [] : [numbers.waitingFor(kept)])
    ].join("; "))
  })

  const cellOf = (spec: string): string => path.basename(spec, ".json")
  const hears: Hears = {
    ended: (spec) => {
      left.delete(cellOf(spec))
      void Effect.runFork(states)
    },
    failed: (spec) => {
      const keeping = Effect.map(Clock.currentTimeMillis, (now) => numbersOf(cellOf(spec)).forEach((number) => numbers.keep(number, now)))
      void Effect.runFork(Effect.andThen(keeping, states))
    }
  }

  /** The run places `cells`, by id. */
  const begins = (cells: ReadonlyArray<string>) =>
    Effect.suspend(() => {
      inTurn = RunTurns.inTurnOf(concurrency, cells.flatMap((cell) => dials.get(cell) ?? []))
      for (const cell of cells) left.add(cell)
      total = cells.length
      return states
    })

  const notes = (): ReadonlyArray<string> => [...(inTurn === undefined ? [] : [inTurn]), ...(waited.size === 0 ? [] : [waitedFor([...waited])])]
  return { begins, hears, notes }
}
