/** Text that grows without end and is kept in a bounded space: its two ends, and how much is left out between them. */

/** The characters kept of each end. */
export const KEPT = 1_000_000

/** The characters a piece of the end takes before the next one starts. */
const PIECE = 65_536

/** `text` in a string of its own: a slice of one holds all of it in memory. */
const copied = (text: string): string => Buffer.from(text, "utf16le").toString("utf16le")

export class BoundedText {
  #head = ""
  /** What follows the head, in pieces: the last {@link KEPT} characters, and what the first piece has before them. */
  readonly #tail: Array<string> = []
  #tailLength = 0
  #length = 0

  add(text: string): void {
    this.#length += text.length
    const room = KEPT - this.#head.length
    if (text.length <= room) {
      this.#head += text
      return
    }
    if (room > 0) this.#head += copied(text.slice(0, room))
    this.#end(text.length - room >= KEPT ? copied(text.slice(-KEPT)) : text.slice(room))
  }

  #end(text: string): void {
    const last = this.#tail.at(-1)
    if (last !== undefined && last.length < PIECE) this.#tail[this.#tail.length - 1] = last + text
    else this.#tail.push(text)
    this.#tailLength += text.length
    while (this.#tailLength - this.#tail[0]!.length >= KEPT) this.#tailLength -= this.#tail.shift()!.length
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
    const tail = this.#tail.join("")
    if (this.leftOut === 0) return this.#head + tail
    const left = `\n... ${this.leftOut.toLocaleString("en-US")} characters left out here. To keep all that a command writes, redirect it to a file.\n`
    return this.#head + left + tail.slice(-KEPT)
  }
}
