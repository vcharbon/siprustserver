/**
 * The file of all that a party heard over its whole call, as a bundle's
 * `media.json` states it (`pivot-replay` `media::listeners`), beside the files
 * per stream. A report that states none, and a file that the campaign removed
 * since, answer nothing.
 */
import type { Heard } from "@sip/rig/call-view"
import * as path from "node:path"

/** The bundle's directory of kept audio. */
export const DIR = "media"

/** Where the audio of a stretch is, or why no file holds it. */
export type HeardIn = Pick<Heard, "file" | "noFile">

interface Kept {
  readonly max_bytes?: number
  readonly listeners?: ReadonlyArray<{ readonly leg: string; readonly file: string }>
  readonly dropped_listeners?: ReadonlyArray<string>
  readonly left_out?: ReadonlyArray<{ readonly stream: number; readonly why: string }>
}

/** What `media`, the report of a bundle that holds the files `present`, says of the audio of stream `stream` that `listener` heard. */
export const heardIn = (media: unknown, present: ReadonlyArray<string>) => (listener: string, stream: number): HeardIn => {
  const kept = (media as { readonly audio_kept?: Kept } | null)?.audio_kept
  const left = kept?.left_out?.find((one) => one.stream === stream)
  if (left !== undefined) return { noFile: left.why }
  if (kept?.dropped_listeners?.includes(listener) === true) return { noFile: `the audio of one case is held to ${kept.max_bytes} bytes` }
  const name = kept?.listeners?.find(({ leg }) => leg === listener)?.file
  const file = present.find((one) => name !== undefined && path.basename(one) === path.basename(name))
  return file === undefined ? {} : { file }
}
