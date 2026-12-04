/**
 * A cell's media summed up on its deciding `media` line, the line's
 * `detail.media` (`pivot-replay` `media::summary::MediaSummary`): over the
 * streams a leg of their call has an endpoint to hear, the most a listener
 * missed at a start, the worst loss after it, the worse of their bands, how
 * many streams and how many their listener heard none of. Read tolerantly: a
 * line stating none, or one lacking a field or holding a value of another
 * kind, sums nothing up. Free of imports, so the viewer's bundle takes it as is.
 */

/** Where a cell's media stands against the listener quality's thresholds. */
export type MediaBand = "normal" | "degraded" | "failing"

/** Every band, best first. */
export const MEDIA_BANDS: ReadonlyArray<MediaBand> = ["normal", "degraded", "failing"]

/** The name of the line whose detail sums the media up. */
export const MEDIA_LINE = "media"

export interface MediaSummary {
  readonly worstStartMs: number
  readonly worstLostMs: number
  readonly band: MediaBand
  readonly streams: number
  readonly unheard: number
}

const count = (value: unknown): number | undefined =>
  typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : undefined

const bandOf = (value: unknown): MediaBand | undefined =>
  MEDIA_BANDS.find((band) => band === value)

const fields = (value: unknown): Readonly<Record<string, unknown>> | undefined =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? value as Readonly<Record<string, unknown>>
    : undefined

/** A line detail's `media`: undefined where it is absent or any of its fields does not read. */
export const readMediaSummary = (detail: unknown): MediaSummary | undefined => {
  const media = fields(fields(detail)?.["media"])
  if (media === undefined) return undefined
  const worstStartMs = count(media["worst_start_ms"])
  const worstLostMs = count(media["worst_lost_ms"])
  const band = bandOf(media["band"])
  const streams = count(media["streams"])
  const unheard = count(media["unheard"])
  if (
    worstStartMs === undefined || worstLostMs === undefined || band === undefined || streams === undefined ||
    unheard === undefined
  ) {
    return undefined
  }
  return { worstStartMs, worstLostMs, band, streams, unheard }
}

/**
 * The summary the `media` line of `lines` states, its band failing where
 * that line fails whatever the detail states, so that it never contradicts
 * the line; undefined where none states one that reads.
 */
export const mediaSummaryOf = (
  lines: ReadonlyArray<{ readonly name: string; readonly detail?: unknown; readonly answer?: string }>
): MediaSummary | undefined => {
  for (const line of lines) {
    if (line.name !== MEDIA_LINE) continue
    const summary = readMediaSummary(line.detail)
    if (summary !== undefined) return line.answer === "fail" ? { ...summary, band: "failing" } : summary
  }
  return undefined
}
