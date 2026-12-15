/**
 * A ladder with its legend, its warnings and its selection, in a scroll box.
 *
 * Three slots, in order, each its own element so a host can line them up
 * across panes: `.pane-controls` (copy, legends, warnings, the caller's own
 * controls), `.pane-detail` (the selected message) and `.ladder-scroll`.
 * The call strip's chips focus the ladder, and its copy, on the calls picked.
 */
import {
  CallLegend,
  focusCalls,
  Ladder,
  ladderToText,
  LadderLegend,
  type LadderEvent,
  type LadderLayout,
  type LadderMark
} from "@sip/viewer-core"
import { useEffect, useMemo, useState, type JSX, type ReactNode } from "react"
import { CopyText } from "./CopyText.tsx"
import { useScrollToRow } from "./scroll.ts"

export interface LadderPaneProps {
  readonly layout: LadderLayout
  readonly heading?: string | undefined
  readonly selectedId: string | undefined
  readonly onSelect: (event: LadderEvent) => void
  readonly statusById?: Readonly<Record<string, "matched" | "missing" | "extra">> | undefined
  /** The verdict's findings, on the rows they were made at. */
  readonly marksById?: Readonly<Record<string, LadderMark>> | undefined
  /** The notation panel; on by default, off where two panes would repeat it. */
  readonly legend?: boolean | undefined
  /** The copy-as-text button; on by default, off where the host puts its own. */
  readonly copy?: boolean | undefined
  /** The warnings folded behind a summary; open by default. */
  readonly compact?: boolean | undefined
  /** The host's own controls, after the legends. */
  readonly controls?: ReactNode | undefined
  /**
   * The selected message, rendered ABOVE the ladder. Each ladder shows its
   * own: reading a delta means holding two messages side by side. Absent
   * where nothing is selected and the host asks for no placeholder.
   */
  readonly detail?: ReactNode | undefined
}

/** Toggles one call in a focus; `undefined` empties it. */
const toggled = (focus: ReadonlySet<string>, callId: string | undefined): ReadonlySet<string> => {
  if (callId === undefined) return new Set()
  const next = new Set(focus)
  if (!next.delete(callId)) next.add(callId)
  return next
}

/**
 * The ladder the pane draws: the calls its strip focuses. A selection the
 * focus hides, made by the host, clears the focus.
 */
const useCallFocus = (layout: LadderLayout, selectedId: string | undefined) => {
  const [focus, setFocus] = useState<ReadonlySet<string>>(new Set())
  const shown = useMemo(() => focusCalls(layout, focus), [layout, focus])
  const hidesSelection = selectedId !== undefined &&
    shown !== layout &&
    !shown.events.some((event) => event.id === selectedId) &&
    layout.events.some((event) => event.id === selectedId)
  useEffect(() => {
    if (hidesSelection) setFocus(new Set())
  }, [hidesSelection])
  const shownIds = useMemo(
    () => shown === layout ? undefined : new Set(shown.events.map((event) => event.id)),
    [layout, shown]
  )
  return {
    focus,
    shown,
    shownIds,
    onFocus: (callId: string | undefined) => setFocus((current) => toggled(current, callId))
  }
}

export const LadderPane = (
  { layout: whole, heading, selectedId, onSelect, statusById, marksById, legend, copy, compact, controls, detail }:
    LadderPaneProps
): JSX.Element => {
  const { focus, shown: layout, shownIds, onFocus } = useCallFocus(whole, selectedId)
  const selected = layout.events.find((event) => event.id === selectedId)
  const scroll = useScrollToRow(
    selected?.y,
    selected !== undefined && selected.kind === "message" ? [selected.x1, selected.x2] : undefined
  )
  return (
    <section className="ladder-pane">
      {heading !== undefined && (
        <header className="ladder-pane-head">
          <h2>{heading}</h2>
          {layout.subtitle && <p className="muted">{layout.subtitle}</p>}
        </header>
      )}
      <div className="pane-controls">
        {(copy ?? true) && (
          <div className="ladder-actions">
            <CopyText text={() => ladderToText(whole, shownIds)} />
          </div>
        )}
        <CallLegend layout={whole} focus={focus} onFocus={onFocus} />
        {(legend ?? true) && <LadderLegend layout={whole} />}
        {layout.warnings.length > 0 && (compact === true
          ? (
            <details className="pane-fold">
              <summary>warnings <span className="count">{layout.warnings.length}</span></summary>
              <ul className="warnings">
                {layout.warnings.map((warning) => <li key={warning}>{warning}</li>)}
              </ul>
            </details>
          )
          : (
            <ul className="warnings">
              {layout.warnings.map((warning) => <li key={warning}>{warning}</li>)}
            </ul>
          ))}
        {controls}
      </div>
      {detail !== undefined && <div className="pane-detail">{detail}</div>}
      <div className="ladder-scroll" ref={scroll.ref}>
        <Ladder
          layout={layout}
          selectedId={selectedId}
          onSelect={(event) => {
            scroll.anchorAt(event.y)
            onSelect(event)
          }}
          statusById={statusById}
          marksById={marksById}
        />
      </div>
    </section>
  )
}
