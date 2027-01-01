/** A file of what a party heard, read against the stretches in which its call says that it heard another. */

/** One stretch: the instants at which its first and its last packet arrived, in seconds from the start of the file. */
export interface Stretch {
  readonly from: number
  readonly to: number
}

/** How long a packet lasts, and how the file is read, in seconds. */
const PACKET = 0.02
/** How much of its talk a party may miss, in seconds, as the verdict of a call allows (`docs/PCAP2TEST_PIVOT_V3.md`), and how far from a stretch its first packet, where it came late, may put the last. */
const MARGIN = 0.2

/**
 * The file `wav`, read against the `stretches` it holds: how long it is, and the instants at which it is silent within one,
 * none where they are `MARGIN` at most in all, or sounds further than `MARGIN` from each.
 */
export const readAgainst = (wav: Buffer, stretches: ReadonlyArray<Stretch>) => {
  const samples = Array.from({ length: (wav.length - 44) / 2 }, (_, n) => wav.readInt16LE(44 + n * 2))
  const packets = Array.from({ length: Math.floor(samples.length / 160) }, (_, n) => ({
    at: n * PACKET,
    sounds: samples.slice(n * 160, (n + 1) * 160).some((sample) => sample !== 0)
  }))
  const isNear = (at: number) => stretches.some(({ from, to }) => at > from - MARGIN && at < to + MARGIN)
  const isWithin = (at: number) => stretches.some(({ from, to }) => at >= from && at <= to)
  const silent = packets.filter(({ at, sounds }) => !sounds && isWithin(at))
  const stray = packets.filter(({ at, sounds }) => sounds && !isNear(at))
  const odd = [...(silent.length * PACKET > MARGIN ? silent : []), ...stray]
  return { seconds: samples.length / 8000, odd: odd.map(({ at }) => at) }
}
