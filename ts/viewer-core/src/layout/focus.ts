/**
 * Call focus: the ladder of a few of its calls, read on its own.
 *
 * Interleaved calls spread one call over many rows and lifelines. Focusing
 * drops the other calls' messages, the rows they alone held and the lifelines
 * no kept message touches, then closes the gaps. Every kept element keeps its
 * id, its order and its place relative to the others.
 */
import {
  isMessageEvent,
  type Block,
  type BlockBranch,
  type Frame,
  type LadderEvent,
  type LadderLayout,
  type Lifeline
} from "./model.ts"

/** Whether an event stays under a focus: a message of no call or of a focused call; every inject. */
const keptEvent = (event: LadderEvent, focus: ReadonlySet<string>): boolean =>
  !isMessageEvent(event) || event.callId === undefined || focus.has(event.callId)

/**
 * The rows that held a message and no longer hold any event. A heading,
 * separator or rejoin row holds none, so it always stays.
 */
const removedRows = (layout: LadderLayout, kept: readonly LadderEvent[]): ReadonlySet<number> => {
  const keptRows = new Set(kept.map((event) => event.row))
  return new Set(layout.events.map((event) => event.row).filter((row) => !keptRows.has(row)))
}

/** Row geometry after the removed rows close up. */
const rowMap = (layout: LadderLayout, removed: ReadonlySet<number>) => {
  const { headerHeight, rowHeight } = layout.options
  const sorted = [...removed].sort((left, right) => left - right)
  /** A row index, or an exclusive end, with the removed rows before it taken out. */
  const index = (row: number): number => row - sorted.filter((gone) => gone < row).length
  const center = (row: number): number => headerHeight + index(row) * rowHeight + rowHeight / 2
  const edge = (row: number): number => headerHeight + index(row) * rowHeight
  const rowAt = (centerY: number): number => Math.round((centerY - headerHeight - rowHeight / 2) / rowHeight)
  return { index, center, edge, rowAt, count: removed.size }
}

/** Keeps the SUT, every lifeline of a focused call and every one a kept message touches. */
const keptLifelines = (
  layout: LadderLayout,
  kept: readonly LadderEvent[],
  focus: ReadonlySet<string>
): readonly Lifeline[] => {
  const touched = new Set(kept.filter(isMessageEvent).flatMap((event) => [event.fromLifeline, event.toLifeline]))
  return layout.lifelines.filter((lifeline) =>
    lifeline.kind === "sut" || touched.has(lifeline.id) || lifeline.callIds.some((id) => focus.has(id))
  )
}

/**
 * The layout reduced to the focused calls. An empty focus, or one naming no
 * call of the layout, returns the layout itself. The i-th kept lifeline takes
 * the i-th original slot and the i-th kept row the i-th original row, so the
 * spacing never changes. `calls` stays whole: the strip lists every call. An
 * `alt` section left with no message keeps its heading row alone; an
 * `unordered` group left with none is dropped.
 */
export const focusCalls = (layout: LadderLayout, callIds: Iterable<string>): LadderLayout => {
  const focus = new Set([...callIds].filter((id) => layout.calls.some((call) => call.id === id)))
  if (focus.size === 0) return layout

  const kept = layout.events.filter((event) => keptEvent(event, focus))
  const rows = rowMap(layout, removedRows(layout, kept))

  const lifelines = keptLifelines(layout, kept, focus).map((lifeline, index) => ({
    ...lifeline,
    index,
    x: layout.lifelines[index]!.x
  }))
  const xById = new Map(lifelines.map((lifeline) => [lifeline.id, lifeline.x]))
  const x0 = lifelines[0]?.x ?? layout.options.marginX
  const x1 = lifelines[lifelines.length - 1]?.x ?? x0
  const oldX1 = layout.lifelines[layout.lifelines.length - 1]?.x ?? x1

  const frames = Object.fromEntries(
    Object.entries(layout.frames).map(([id, frame]) => [id, {
      ...frame,
      x0,
      x1,
      lifelineX: Object.fromEntries(
        Object.keys(frame.lifelineX).flatMap((lifelineId) => {
          const x = xById.get(lifelineId)
          return x === undefined ? [] : [[lifelineId, x]]
        })
      )
    } satisfies Frame])
  )

  const events = kept.map((event): LadderEvent => {
    const moved = { row: rows.index(event.row), y: rows.center(event.row) }
    if (!isMessageEvent(event)) return { ...event, ...moved }
    const xOf = (lifelineId: string, old: number): number => xById.get(lifelineId) ?? (old <= x0 ? x0 : x1)
    return {
      ...event,
      ...moved,
      x1: xOf(event.fromLifeline, event.x1),
      x2: xOf(event.toLifeline, event.x2)
    }
  })

  const branch = (section: BlockBranch): BlockBranch => ({
    ...section,
    x0,
    x1,
    rowCount: events.filter((event) => event.frameId === section.frameId).length,
    rowStart: rows.index(section.rowStart),
    rowEnd: rows.index(section.rowEnd),
    y0: rows.edge(section.rowStart),
    y1: rows.edge(section.rowEnd),
    headingY: rows.center(rows.rowAt(section.headingY)),
    separatorY: section.separatorY === undefined ? undefined : rows.center(rows.rowAt(section.separatorY))
  })
  const blocks = layout.blocks
    .map((block): Block => ({
      ...block,
      rowStart: rows.index(block.rowStart),
      rowEnd: rows.index(block.rowEnd),
      y0: rows.edge(block.rowStart),
      y1: rows.edge(block.rowEnd),
      x0,
      x1,
      branches: block.branches.map(branch),
      rejoinY: block.rejoinY === undefined ? undefined : rows.center(rows.rowAt(block.rejoinY))
    }))
    .filter((block) => block.rowEnd > block.rowStart)

  return {
    ...layout,
    lifelines,
    frames,
    events,
    blocks,
    rowCount: layout.rowCount - rows.count,
    width: layout.width - (oldX1 - x1),
    height: layout.height - rows.count * layout.options.rowHeight
  }
}

/** The ids of the events a focus keeps; `undefined` where the focus keeps the whole layout. */
export const focusedEventIds = (layout: LadderLayout, callIds: Iterable<string>): ReadonlySet<string> | undefined => {
  const shown = focusCalls(layout, callIds)
  return shown === layout ? undefined : new Set(shown.events.map((event) => event.id))
}
