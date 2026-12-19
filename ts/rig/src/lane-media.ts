/**
 * How a lane's shape-mode media is judged, the lane file's `[media]`
 * table (ADR-0060 appendix §11), on a hosted lane or a declared simulated one:
 *
 * - `judged_by`: `packets`, the default, matches each packet sent to one
 *   heard by its RTP numbering; `audio` holds the audio each listener played
 *   out to the audio each stream sent, so a system that re-originates or
 *   transcodes RTP is followed (`pivot-replay` `media/audio.rs`).
 * - `playout_depth_ms`: the depth of each listener's playout buffer under
 *   `audio`; the receiver's own depth where it is not stated.
 *
 * The table is refused on a lane whose target carries no media (a simulated
 * lane stating no target among them), and `playout_depth_ms` where the media
 * is not judged by audio.
 */
import * as Schema from "effect/Schema"

/** The models a lane's media is judged by. */
export const JUDGED_BY = ["packets", "audio"] as const
export type JudgedBy = (typeof JUDGED_BY)[number]

/** The `[media]` table as a lane file states it. */
export const Table = Schema.Struct({
  judged_by: Schema.optionalKey(Schema.Literals(JUDGED_BY)),
  playout_depth_ms: Schema.optionalKey(Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)))
})
export type Table = Schema.Schema.Type<typeof Table>

/** A lane's media judged by audio, through a playout buffer of `playout_depth_ms` where it states one. */
export interface ByAudio {
  readonly judged_by: "audio"
  readonly playout_depth_ms?: number
}

/** Why `table`, stated on a lane that plays media through its target where `media` holds, does not hold, or `undefined`. */
export const meaningOf = (table: Table, media: boolean): string | undefined => {
  if (!media) return "media: the lane plays no media through a target, so none is judged: a lane whose target carries media states it"
  if (table.judged_by !== "audio" && table.playout_depth_ms !== undefined) {
    return "media.playout_depth_ms: a playout buffer is the audio model's: state judged_by = \"audio\""
  }
  return undefined
}

/** What `table` states where it judges by audio; `undefined` under packets or where none is stated. */
export const byAudioOf = (table: Table | undefined): ByAudio | undefined => {
  if (table?.judged_by !== "audio") return undefined
  return table.playout_depth_ms === undefined
    ? { judged_by: "audio" }
    : { judged_by: "audio", playout_depth_ms: table.playout_depth_ms }
}
