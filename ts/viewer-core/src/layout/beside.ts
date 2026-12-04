/**
 * Where a row's own marks stand right of its arrow: past the stream bars
 * beside the lane its arrow ends at, so a badge or a control never covers a
 * bar.
 */
import { MEDIA_BAR } from "../flows/media-layout.ts"
import type { LadderLayout } from "./model.ts"

/** The x right of a row whose rightmost end is `x`: past the stream bars beside that lane, where any stand. */
export const besideX = (layout: LadderLayout, x: number): number =>
  Math.max(
    x + 12,
    ...(layout.media?.bars ?? [])
      .filter((bar) => bar.x > x && bar.x < x + layout.options.laneWidth / 2)
      .map((bar) => bar.x + MEDIA_BAR.width + 6)
  )
