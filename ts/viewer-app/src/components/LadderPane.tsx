/**
 * A ladder with its legend, its warnings and its selection, in a scroll box.
 *
 * Three slots, in order, each its own element so a host can line them up
 * across panes: `.pane-controls` (copy, legends, warnings, the caller's own
 * controls), `.pane-detail` (the selected message) and `.ladder-scroll`, where
 * a host's layer (a player's controls and cursor) stands over the ladder; under
 * them the line reading the run's streams, where the ladder draws any.
 * The call strip's chips focus the ladder, and its copy, on the calls picked.
 */
import {
  CallLegend,
  focusCalls,
  focusedEventIds,
  Ladder,
  ladderToText,
  LadderLegend,
  type LadderEvent,
  type LadderLayout,
  type LadderMark,
  RunMediaLegend
} from "@sip/viewer-core"
import { useMemo, type JSX, type ReactNode } from "react"
import { type CallFocus, useCallFocus } from "./call-focus.ts"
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
  /** The call focus, held by a host that copies the ladder itself; absent, the pane holds its own. */
  readonly callFocus?: CallFocus | undefined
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
  /** A layer over the ladder, on its coordinates, scrolling with it; absent, the ladder stands alone. */
  readonly overlay?: ReactNode | undefined
}

export const LadderPane = (
  { layout: whole, heading, selectedId, onSelect, statusById, marksById, legend, copy, callFocus, compact, controls, detail, overlay }:
    LadderPaneProps
): JSX.Element => {
  const own = useCallFocus(whole, selectedId)
  const { focus, onFocus } = callFocus ?? own
  const layout = useMemo(() => focusCalls(whole, focus), [whole, focus])
  const selected = layout.events.find((event) => event.id === selectedId)
  const scroll = useScrollToRow(
    selected?.y,
    selected !== undefined && selected.kind === "message" ? [selected.x1, selected.x2] : undefined
  )
  const ladder = (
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
            <CopyText text={() => ladderToText(whole, focusedEventIds(whole, focus))} />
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
        {overlay === undefined ? ladder : (
          <div className="ladder-stage">
            {ladder}
            {overlay}
          </div>
        )}
      </div>
      <RunMediaLegend layout={whole} />
    </section>
  )
}
