/**
 * The one line that reads a run's streams on its ladder: the filled bar is the
 * time a stream was sent, the hollow one the time its listener heard it, the
 * colour its band, a diamond a telephone event where one is marked, a row's
 * tooltip its figures in full. Drawn only under a
 * ladder that holds a stream's row.
 */
import type { JSX } from "react"
import type { LadderLayout } from "../layout/model.ts"
import { MEDIA_BAR } from "../flows/media-layout.ts"

const Swatch = ({ classes }: { readonly classes: string }): JSX.Element => (
  <svg className="fv-media-swatch" width={MEDIA_BAR.width + 2} height={14} aria-hidden="true">
    <rect x={1} y={1} width={MEDIA_BAR.width} height={12} rx={2} className={`fv-media-bar ${classes}`} />
  </svg>
)

export const RunMediaLegend = ({ layout }: { readonly layout: LadderLayout }): JSX.Element | null => {
  if (layout.media === undefined || layout.media.rows.length === 0) return null
  return (
    <p className="fv-media-legend">
      <span><Swatch classes="fv-media-normal" /> sent</span>
      <span><Swatch classes="fv-media-heard fv-media-normal" /> heard</span>
      <span>
        <Swatch classes="fv-media-normal" /> normal <Swatch classes="fv-media-degraded" /> degraded{" "}
        <Swatch classes="fv-media-failing" /> failing
      </span>
      {(layout.media.marks ?? []).length > 0 && (
        <span>
          <svg className="fv-media-swatch" width={12} height={14} aria-hidden="true">
            <path d="M 6 2 l 5 5 l -5 5 l -5 -5 Z" className="fv-media-mark" />
          </svg>{" "}
          telephone event
        </span>
      )}
      <span>a row's tooltip holds its stream's figures in full</span>
    </p>
  )
}
