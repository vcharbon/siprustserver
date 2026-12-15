/**
 * The call focus of one ladder: which calls its strip picked.
 *
 * A focus belongs to one document: another title or another set of calls
 * starts empty. A host moving the selection onto a message the focus hides
 * clears the focus; changing the focus itself never does.
 */
import { focusCalls, type LadderLayout } from "@sip/viewer-core"
import { useEffect, useState } from "react"

const NONE: ReadonlySet<string> = new Set()

/** One call toggled in a focus; `undefined` empties it. */
export const toggledFocus = (focus: ReadonlySet<string>, callId: string | undefined): ReadonlySet<string> => {
  if (callId === undefined) return NONE
  const next = new Set(focus)
  if (!next.delete(callId)) next.add(callId)
  return next
}

/** The document a focus belongs to: the layout's title and its call ids. */
export const focusOwner = (layout: LadderLayout | undefined): string =>
  layout === undefined ? "" : [layout.title, ...layout.calls.map((call) => call.id)].join("\n")

/** Whether the focus hides the selected event of the whole layout. */
export const focusHides = (
  layout: LadderLayout | undefined,
  focus: ReadonlySet<string>,
  selectedId: string | undefined
): boolean => {
  if (layout === undefined || selectedId === undefined) return false
  const shown = focusCalls(layout, focus)
  return shown !== layout &&
    layout.events.some((event) => event.id === selectedId) &&
    !shown.events.some((event) => event.id === selectedId)
}

export interface CallFocus {
  readonly focus: ReadonlySet<string>
  readonly onFocus: (callId: string | undefined) => void
}

/** The focus state of one ladder, for a pane or a host that copies the ladder itself. */
export const useCallFocus = (layout: LadderLayout | undefined, selectedId: string | undefined): CallFocus => {
  const owner = focusOwner(layout)
  const [state, setState] = useState<{ readonly owner: string; readonly focus: ReadonlySet<string> }>({
    owner,
    focus: NONE
  })
  const focus = state.owner === owner ? state.focus : NONE
  const hides = focusHides(layout, focus, selectedId)
  useEffect(() => {
    if (hides) setState({ owner, focus: NONE })
  }, [selectedId])
  return {
    focus,
    onFocus: (callId) => setState({ owner, focus: toggledFocus(focus, callId) })
  }
}
