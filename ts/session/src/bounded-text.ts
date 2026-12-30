/** Text that grows without end and is kept in a bounded space: its two ends, and how much is left out between them. */

/** The characters kept of each end. */
export const KEPT = 1_000_000

/** `text` in a string of its own: a slice of one holds all of it in memory. */
const copied = (text: string): string => Buffer.from(text, "utf16le").toString("utf16le")

export class BoundedText {
  #head = ""
  /** What follows the head: its last {@link KEPT} characters at least, twice as many at most. */
  #tail = ""
  #length = 0

  add(text: string): void {
    this.#length += text.length
    const room = KEPT - this.#head.length
    if (text.length <= room) {
      this.#head += text
      return
    }
    if (room > 0) this.#head += copied(text.slice(0, room))
    const rest = text.length - room
    if (rest >= KEPT) this.#tail = copied(text.slice(-KEPT))
    else this.#tail += room > 0 ? text.slice(room) : text
    if (this.#tail.length > 2 * KEPT) this.#tail = this.#tail.slice(-KEPT)
  }

  /** The characters added, those left out included. */
  get length(): number {
    return this.#length
  }

  get leftOut(): number {
    return Math.max(0, this.#length - 2 * KEPT)
  }

  /** All of it, or its two ends around a line that says how much is left out. */
  toString(): string {
    if (this.leftOut === 0) return this.#head + this.#tail
    const left = `\n... ${this.leftOut.toLocaleString("en-US")} characters left out here. To keep all that a command writes, redirect it to a file.\n`
    return this.#head + left + this.#tail.slice(-KEPT)
  }
}
