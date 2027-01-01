/** A file of what a party heard, read against the stretches in which its call says that it heard another. */

/** One stretch: the instants at which its first and its last packet arrived, in seconds from the start of the file. */
export interface Stretch {
  readonly from: number
  readonly to: number
}

/** How far the edge of a stretch may stand from the first and the last sample, in seconds: two packets. */
const EDGE = 0.04

/** The file `wav`, read against the `stretches` it holds: how long it is, and the instants at which it is silent within one or sounds between them. */
export const readAgainst = (wav: Buffer, stretches: ReadonlyArray<Stretch>) => {
  const samples = Array.from({ length: (wav.length - 44) / 2 }, (_, n) => wav.readInt16LE(44 + n * 2))
  const frames = Array.from({ length: Math.floor(samples.length / 160) }, (_, n) => ({
    at: n * 0.02,
    sounds: samples.slice(n * 160, (n + 1) * 160).some((sample) => sample !== 0)
  }))
  const near = (at: number, by: number) => stretches.some(({ from, to }) => at > from - by && at + 0.02 < to + by)
  const odd = frames.filter(({ at, sounds }) => (sounds ? !near(at, EDGE) : near(at, -EDGE)))
  return { seconds: samples.length / 8000, odd: odd.map(({ at }) => at) }
}
