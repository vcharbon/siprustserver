/**
 * A run's kept audio on its own clock: each stream whose report names a file
 * of what its listener heard, the file placed where its first sample stands.
 * Sample 0 is the stream's first packet sent, `starts_after_due_ms` after its
 * due instant, the due instant anchored as the ladder anchors it
 * (`media.ts`); the file lasts its samples at its rate. A stream whose start
 * step no row records, or whose report names no file, has no place: nothing
 * is guessed.
 */
import type { ReplayedStream } from "../flows/replay-join.ts"
import type { RecordedMessage } from "./parse.ts"
import { runDueUs, stepInstants } from "./media.ts"

/** One stream's kept file on the run's clock. */
export interface StreamAudioPlace {
  /** Its index in the replayed document's `media.streams`. */
  readonly stream: number
  readonly fromLeg: string
  /** The leg whose endpoint heard it; undefined where none did. */
  readonly toLeg: string | undefined
  /** The file's path in the bundle, as the report names it. */
  readonly file: string
  /** Its first sample, in microseconds from the run's start, as the recording's rows count. */
  readonly fromUs: number
  /** Just past its last sample, on the same clock. */
  readonly toUs: number
}

/** The place of each stream of `streams` whose report names a kept file, against `messages`, in stream order. */
export const streamAudioPlaces = (
  messages: readonly RecordedMessage[],
  streams: readonly ReplayedStream[]
): readonly StreamAudioPlace[] => {
  const instants = stepInstants(messages)
  return streams.flatMap((one): StreamAudioPlace[] => {
    if (one.outcome.kind !== "judged") return []
    const { figures } = one.outcome
    const dueUs = runDueUs(instants, one)
    if (figures.audio === undefined || dueUs === undefined) return []
    const fromUs = dueUs + figures.audio.startsAfterDueMs * 1000
    return [{
      stream: figures.stream,
      fromLeg: figures.fromLeg,
      toLeg: figures.toLeg,
      file: figures.audio.file,
      fromUs,
      toUs: fromUs + (figures.audio.samples * 1_000_000) / figures.audio.rate
    }]
  })
}
