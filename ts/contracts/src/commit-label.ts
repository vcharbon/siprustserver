/**
 * A run component's COMMIT as every view shows it: the commit's first ten
 * digits, `-dirty` after them where the tree it was built from differed from
 * it. A dirty run is shown and counted like any other; the suffix is the only
 * mark it carries. Free of imports, so the viewer's bundle takes it as is.
 */

/** A component as its provenance records it. */
interface Component {
  readonly sha: string | null
  readonly dirty?: boolean | null | undefined
}

const DIRTY = "-dirty"

/** A component's commit whole, its mark after it; null where none was taken. */
export const markedCommit = ({ dirty, sha }: Component): string | null =>
  sha === null ? null : `${sha}${dirty === true ? DIRTY : ""}`

/** What a marked commit is shown as: its first ten digits, its mark kept; "unknown" where none was taken. */
export const shortCommit = (marked: string | null): string => {
  if (marked === null) return "unknown"
  return marked.endsWith(DIRTY) ? `${marked.slice(0, -DIRTY.length).slice(0, 10)}${DIRTY}` : marked.slice(0, 10)
}

/** What a component's commit is shown as; "unknown" where none was taken. */
export const commitLabel = (component: Component): string => shortCommit(markedCommit(component))
