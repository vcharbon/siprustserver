/**
 * The audio that each party received over its whole call, as a bundle's
 * `media.json` states it (`pivot-replay` `media::listeners`), beside the files
 * per stream: its file, and what it received that the file does not hold. A
 * report that states none answers nothing.
 */
import type { Heard, ListenerAudio } from "@sip/rig/call-view"
import * as path from "node:path"

/** The bundle's directory of kept audio. */
export const DIR = "media"

/** Where the audio of a stretch is, and what is missing of it. */
export type HeardIn = Pick<Heard, "file" | "lacks">

interface Lack {
  readonly why: string
  /** The streams that some of it is of; none where it is of no party's, or why there is no file. */
  readonly streams?: ReadonlyArray<number>
}

interface Listener {
  readonly leg: string
  readonly audio?: { readonly file: string }
  readonly lacks?: ReadonlyArray<Lack>
}

const REMOVED: Lack = { why: "its file was removed: a run asked for the audio of failing cases keeps that of no other" }

/** The listeners `media` states, each with its file where `present` has it. */
const listenersOf = (media: unknown, present: ReadonlyArray<string>) => {
  const report = media as { readonly audio_kept?: { readonly listeners?: ReadonlyArray<Listener> } } | null
  return (report?.audio_kept?.listeners ?? []).map(({ audio, lacks = [], leg }) => {
    const file = audio === undefined ? undefined : present.find((one) => path.basename(one) === path.basename(audio.file))
    return { leg, file, lacks: audio !== undefined && file === undefined ? [REMOVED] : lacks }
  })
}

/** The audio of each party that `media` states, the report of a bundle that holds the files `present`. */
export const audioOf = (media: unknown, present: ReadonlyArray<string>): ReadonlyArray<ListenerAudio> =>
  listenersOf(media, present).map(({ file, lacks, leg }) => ({
    listener: leg,
    ...(file === undefined ? {} : { file }),
    lacks: lacks.map(({ why }) => why)
  }))

/** What `media`, the report of a bundle that holds the files `present`, says of the audio of stream `stream` that `listener` heard. */
export const heardIn = (media: unknown, present: ReadonlyArray<string>) => {
  const listeners = listenersOf(media, present)
  return (listener: string, stream: number): HeardIn => {
    const found = listeners.find(({ leg }) => leg === listener)
    if (found === undefined) return {}
    const lacks = found.lacks.filter(({ streams }) => streams?.includes(stream) ?? found.file === undefined).map(({ why }) => why)
    return { ...(found.file === undefined ? {} : { file: found.file }), ...(lacks.length === 0 ? {} : { lacks: lacks.join("; ") }) }
  }
}
