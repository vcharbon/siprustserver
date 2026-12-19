/**
 * The playback cursor on a run's ladder: the height an instant of the run's
 * clock stands at, interpolated between the rows that state an instant (the
 * messages, by their observed instant, and the streams' rows), in the order
 * the ladder draws them. Before the first such row the cursor stands on it,
 * after the last on that one; rows of one instant are passed at once, the
 * cursor reaching the first of them and leaving from the last.
 */
import type { LadderEvent, LadderLayout } from "../layout/model.ts"

interface Timed {
  readonly atUs: number
  readonly y: number
}

/** The instant `event` was observed at on the run's clock; undefined where it states none. */
export const eventAtUs = (event: LadderEvent): number | undefined => {
  for (const decoration of event.decorations) {
    if (decoration.kind === "observed") return decoration.atUs
  }
  return undefined
}

const timed = new WeakMap<LadderLayout, readonly Timed[]>()

/** The rows of `layout` that state an instant, top to bottom, each instant at least the one above it; read once per layout. */
const timedRows = (layout: LadderLayout): readonly Timed[] => {
  const held = timed.get(layout)
  if (held !== undefined) return held
  const read = readTimedRows(layout)
  timed.set(layout, read)
  return read
}

const readTimedRows = (layout: LadderLayout): readonly Timed[] => {
  const rows: Timed[] = []
  for (const event of layout.events) {
    const atUs = eventAtUs(event)
    if (atUs !== undefined) rows.push({ atUs, y: event.y })
  }
  for (const row of layout.media?.rows ?? []) rows.push({ atUs: row.atMs * 1000, y: row.y })
  rows.sort((left, right) => left.y - right.y)
  let latest = Number.NEGATIVE_INFINITY
  return rows.map((row) => {
    latest = Math.max(latest, row.atUs)
    return { atUs: latest, y: row.y }
  })
}

/** The height of `atUs` on `layout`'s ladder; undefined where no row states an instant. */
export const yAtUs = (layout: LadderLayout, atUs: number): number | undefined => {
  const rows = timedRows(layout)
  const next = rows.findIndex((row) => row.atUs >= atUs)
  if (next === -1) return rows[rows.length - 1]?.y
  const after = rows[next]
  const before = rows[next - 1]
  if (after === undefined) return undefined
  if (before === undefined || after.atUs === atUs) return after.y
  return before.y + ((after.y - before.y) * (atUs - before.atUs)) / (after.atUs - before.atUs)
}
