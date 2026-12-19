/**
 * The streams on a ladder: each bar the layout places beside a lane,
 * coloured by its stream's tone (a captured stream's fitness, a replayed
 * one's band), hollow where it is the time a listener heard it, a diamond on
 * it at each instant the layout marks (a telephone event), and one arrow
 * per event of it, sender to taker, its full figures its tooltip. Each set takes
 * a class of its own (`fv-media-set-<key>`), so a second set reads apart from
 * the capture's.
 */
import type { JSX } from "react"
import { type FlowsMediaLayout, type FlowsMediaRow, MEDIA_BAR, type MediaTone } from "../flows/media-layout.ts"

const TONE_CLASS: Readonly<Record<MediaTone, string>> = {
  fit: "fv-media-fit",
  fit_with_notes: "fv-media-notes",
  unfit: "fv-media-unfit",
  normal: "fv-media-normal",
  degraded: "fv-media-degraded",
  failing: "fv-media-failing"
}

/** The classes of a stream's bar and rows: its set, its tone, whether it is the one selected. */
export const mediaClasses = (
  part: { readonly setKey: string; readonly tone: MediaTone; readonly streamId: string },
  selected: string | undefined
): string =>
  [
    "fv-media",
    `fv-media-set-${part.setKey}`,
    TONE_CLASS[part.tone],
    part.streamId === selected ? "fv-media-selected" : ""
  ].filter(Boolean).join(" ")

/** Half the width of an instant's mark on a bar: a diamond a little wider than the bar. */
const MARK_HALF = MEDIA_BAR.width / 2 + 2

const MediaRow = (
  { row, selected, onSelect }: {
    row: FlowsMediaRow
    selected: string | undefined
    onSelect: ((streamId: string) => void) | undefined
  }
): JSX.Element => {
  const midX = (row.x1 + row.x2) / 2
  return (
    <g
      className={`fv-arrow fv-media-row fv-media-${row.kind} ${mediaClasses(row, selected)}`}
      onClick={onSelect === undefined ? undefined : () => onSelect(row.streamId)}
    >
      <rect
        x={Math.min(row.x1, row.x2) - 4}
        y={row.y - 15}
        width={Math.abs(row.x2 - row.x1) + 8}
        height={28}
        className="fv-arrow-hit"
      />
      {row.x1 !== row.x2 && <line x1={row.x1} x2={row.x2} y1={row.y} y2={row.y} markerEnd="url(#fv-arrowhead)" />}
      <text x={midX} y={row.y - 4} className="fv-arrow-label">{row.label}</text>
      <text x={midX} y={row.y + 11} className="fv-arrow-sub">{row.sublabel}</text>
      <text x={12} y={row.y + 4} className="fv-datagram-time">{`${row.atMs.toFixed(1)}ms`}</text>
      {row.title !== undefined && <title>{row.title}</title>}
    </g>
  )
}

export interface MediaRowsProps {
  readonly media: FlowsMediaLayout
  readonly top: number
  readonly height: number
  /** The stream whose bar and rows are drawn selected. */
  readonly selected?: string | undefined
  readonly onSelect?: ((streamId: string) => void) | undefined
}

export const MediaRows = ({ media, top, height, selected, onSelect }: MediaRowsProps): JSX.Element | null => {
  if (media.rows.length === 0) return null
  return (
    <g className="fv-media-plane">
      {media.unplacedX !== undefined && (
        <g className="fv-media-unplaced">
          <line x1={media.unplacedX} x2={media.unplacedX} y1={top} y2={height - 8} className="fv-lifeline-line" />
          <text x={media.unplacedX} y={top - 6} className="fv-lifeline-label">
            no lane
            <title>streams whose hop shows no initial INVITE: no dialog end to stand on</title>
          </text>
        </g>
      )}
      {media.bars.map((bar, index) => (
        <rect
          key={`${bar.streamId}:${index}`}
          x={bar.x}
          y={bar.y1}
          width={MEDIA_BAR.width}
          height={bar.y2 - bar.y1}
          rx={2}
          className={`fv-media-bar${bar.heard === true ? " fv-media-heard" : ""} ${mediaClasses(bar, selected)}`}
          onClick={onSelect === undefined ? undefined : () => onSelect(bar.streamId)}
        />
      ))}
      {(media.marks ?? []).map((mark, index) => (
        <path
          key={`${mark.streamId}:mark:${index}`}
          d={`M ${mark.x} ${mark.y - MARK_HALF} l ${MARK_HALF} ${MARK_HALF} l ${-MARK_HALF} ${MARK_HALF} l ${-MARK_HALF} ${-MARK_HALF} Z`}
          className={`fv-media-mark ${mediaClasses(mark, selected)}`}
          onClick={onSelect === undefined ? undefined : () => onSelect(mark.streamId)}
        >
          <title>{mark.title}</title>
        </path>
      ))}
      {media.rows.map((row) => <MediaRow key={row.id} row={row} selected={selected} onSelect={onSelect} />)}
    </g>
  )
}
