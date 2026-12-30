/** Replacements made in a text, and the way back from the text they give to the one they were made in. */

/** `remove` characters at `at` give way to `insert`. */
export interface Edit {
  readonly at: number
  readonly remove: number
  readonly insert: string
}

export interface Edited {
  readonly text: string
  /** The offset in the first text of the character at `offset` of the edited one; a character an edit inserted answers the edit's own place. */
  readonly originOf: (offset: number) => number
}

/** `text` with `edits` made, two edits at one place in the order given. */
export const edited = (text: string, edits: ReadonlyArray<Edit>): Edited => {
  const ordered = edits.toSorted((a, b) => a.at - b.at)
  const kept: Array<{ readonly from: number; readonly to: number; readonly origin: number }> = []
  let out = ""
  let read = 0
  for (const edit of ordered) {
    kept.push({ from: out.length, to: out.length + edit.at - read, origin: read })
    out += text.slice(read, edit.at) + edit.insert
    read = edit.at + edit.remove
  }
  kept.push({ from: out.length, to: out.length + text.length - read, origin: read })
  out += text.slice(read)
  return {
    text: out,
    originOf: (offset) => {
      const at = kept.findLast((span) => span.from <= offset) ?? kept[0]!
      return at.origin + Math.min(offset, at.to) - at.from
    }
  }
}
