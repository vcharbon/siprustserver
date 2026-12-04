/**
 * A campaign cell's ladder as its call details draw it: what the run put on
 * the wire, laid out against the cell's document, and its streams among the
 * messages where its bundle holds a media report that reads; with that
 * report read, for its tables. A cell with no report draws the messages
 * alone, as a run's ladder does.
 */
import { buildRecordingLayout, type LadderLayout, parseRecording, type RunRecording } from "@sip/viewer-core"
import type { TriageStudyCellDetail } from "./api.ts"
import { cellDocument } from "./opening.ts"
import { type ReadReplay, readDetailMedia } from "./replay-media.ts"

export interface CellLadder {
  readonly recording: RunRecording
  readonly layout: LadderLayout
  /** The bundle's media report read; undefined where it holds none and states no problem with one. */
  readonly media: ReadReplay | undefined
}

/** `detail`'s ladder, titled `title`, its subtitle counting its legs, messages and the streams its report judged. */
export const cellLadder = (
  detail: Pick<TriageStudyCellDetail, "recording" | "pivot" | "media" | "mediaProblem">,
  title: string
): CellLadder => {
  const recording = parseRecording(detail.recording ?? {})
  const media = readDetailMedia(detail)
  const document = cellDocument(detail.pivot, undefined)
  const judged = media?.media?.streams.length
  const layout = buildRecordingLayout(recording, {
    document: document.ok ? document.document : undefined,
    title,
    subtitle: [
      `${recording.legs.length} legs`,
      `${recording.messages.length} messages`,
      judged === undefined ? undefined : `${judged} ${judged === 1 ? "stream" : "streams"}`
    ].filter((part) => part !== undefined).join(" · "),
    media: media?.media === undefined ? undefined : media.streams
  })
  return { recording, layout, media }
}
