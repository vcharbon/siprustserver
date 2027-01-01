/**
 * How a lane's shape-mode media is judged, the lane file's `[media]`
 * table ({@link Table}), on a hosted lane or a declared simulated one. A lane
 * whose target carries no media reads nothing of it.
 */
import * as Schema from "effect/Schema"

/** The models a lane's media is judged by. */
export const JUDGED_BY = ["packets", "audio"] as const
export type JudgedBy = (typeof JUDGED_BY)[number]

/** The `[media]` table as a lane file states it. */
export const Table = Schema.Struct({
  judged_by: Schema.optionalKey(Schema.Literals(JUDGED_BY)).annotateKey({
    description: "packets: each packet sent is matched to one heard by its RTP numbering; audio: the audio each listener played out is compared with the audio sent, which follows a system that re-originates or transcodes RTP. The short form of a lane takes audio.",
    default: "packets"
  }),
  playout_depth_ms: Schema.optionalKey(Schema.Int.check(Schema.isGreaterThanOrEqualTo(1))).annotateKey({ description: "With audio: the depth, in ms, of each listener's playout buffer; the receiver's own where absent." })
})
export type Table = Schema.Schema.Type<typeof Table>

/** A lane's media judged by audio, through a playout buffer of `playout_depth_ms` where it states one. */
export interface ByAudio {
  readonly judged_by: "audio"
  readonly playout_depth_ms?: number
}

/** What `table` states where it judges by audio; `undefined` under packets or where none is stated. */
export const byAudioOf = (table: Table | undefined): ByAudio | undefined => {
  if (table?.judged_by !== "audio") return undefined
  return table.playout_depth_ms === undefined
    ? { judged_by: "audio" }
    : { judged_by: "audio", playout_depth_ms: table.playout_depth_ms }
}
