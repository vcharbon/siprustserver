/** The numbers of a lane that a failed call still keeps: its batch process gives such a number to the next call 64·T1 after the end, for a leg may be outstanding. */

/** 64·T1 (RFC 3261 §17.1.1.2), in ms. */
const KEPT_MS = 32_000

const HOLDS = `a failed call keeps its number for ${KEPT_MS / 1000} s`

export class RunNumbers {
  /** When each is free, in epoch milliseconds. */
  readonly #free = new Map<string, number>()

  /** The call to `number` failed at `now`. */
  keep(number: string, now: number): void {
    this.#free.set(number, now + KEPT_MS)
  }

  /** The batch process that kept them ended. */
  clear(): void {
    this.#free.clear()
  }

  /** Those of `numbers` that are kept at `now`. */
  keptOf(numbers: Iterable<string>, now: number): ReadonlyArray<string> {
    return [...new Set(numbers)].filter((number) => (this.#free.get(number) ?? 0) > now)
  }

  /** What a run says of its calls to `kept` while they wait. */
  waitingFor(kept: ReadonlyArray<string>): string {
    const free = new Date(Math.max(...kept.map((number) => this.#free.get(number) ?? 0)))
    return `${HOLDS}, so the next one to ${kept.join(", ")} may wait until ${free.toISOString().slice(11, 19)}Z`
  }
}

/** What the result of a run says of its calls to `numbers`, which found them kept. */
export const waitedFor = (numbers: ReadonlyArray<string>): string =>
  `${HOLDS}: a call to ${numbers.join(", ")} may have waited for it. A case that dials another number starts at once`
