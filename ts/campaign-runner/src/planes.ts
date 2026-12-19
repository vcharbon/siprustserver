/**
 * The planes a cell exercised on its lane (`@sip/rig` `Planes`), reported on
 * every judged cell as one informative line of the rig's, `planes`: what its
 * case asks for as expected, what the lane exercised as seen. The runner
 * injects a case's signalling. A case asking for media has it replayed on a
 * lane whose target carries media (`pivot-replay`'s shape mode), which writes
 * what came out into the cell's bundle as `media.json`: the line says the
 * mode, how many streams were judged and how many of them never played, how
 * many were not played for a stated reason and how many fell due after their
 * leg's media ended. Where the lane's target carries no
 * media, or the bundle holds no `media.json` that reads, the case ran its
 * signalling alone and the line is not checkable, saying why. The line
 * decides nothing: the cell neither fails nor goes unverified for it.
 */
import { Verification } from "@sip/contracts"
import { type LaneView, Planes } from "@sip/rig"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Result from "effect/Result"
import * as Schema from "effect/Schema"
import * as path from "node:path"

/** The name of the line. */
export const LINE = "planes"

/** Why a case's media is not exercised on a lane whose target carries none. */
export const NOT_EXERCISED = "media not exercised on this lane"

/** Why a case's media is not exercised on a lane whose target carries it, where its bundle holds no media report. */
export const NOT_REPLAYED = "media not replayed: the cell's bundle holds no media.json"

/** The file of a cell's bundle the replay tool writes what its media came to in. */
export const MEDIA_FILE = "media.json"

/** What the line reads of `media.json` (`pivot-replay` `MediaReport`): the mode, the audio, the streams judged and whether each played, those not played and those due after their leg's media ended. */
export const Replayed = Schema.Struct({
  mode: Schema.String,
  audio: Schema.String,
  figures: Schema.Struct({
    streams: Schema.Array(Schema.Struct({ played: Schema.optionalKey(Schema.Boolean) })),
    legs: Schema.Array(Schema.Struct({
      unplayed: Schema.Array(Schema.Unknown),
      ended_before: Schema.optionalKey(Schema.Array(Schema.Unknown))
    }))
  })
})
export interface Replayed extends Schema.Schema.Type<typeof Replayed> {}

/** A bundle's media report: read, or why it does not read; `undefined` where the bundle holds none. */
export type Bundled = { readonly read: Replayed } | { readonly unread: string } | undefined

const decodeReplayed = Schema.decodeUnknownResult(Schema.fromJsonString(Replayed))

/** The media report of the cell bundle at `bundle`. */
export const bundledOf = (bundle: string): Effect.Effect<Bundled, never, FileSystem.FileSystem> =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    const file = path.join(bundle, MEDIA_FILE)
    if (!(yield* fs.exists(file).pipe(Effect.orElseSucceed(() => false)))) return undefined
    const text = yield* fs.readFileString(file).pipe(Effect.result)
    if (Result.isFailure(text)) return { unread: `${MEDIA_FILE} does not read: ${text.failure.message}` }
    const decoded = decodeReplayed(text.success)
    return Result.isFailure(decoded) ? { unread: `${MEDIA_FILE} does not read: ${decoded.failure.message.split("\n")[0]}` } : { read: decoded.success }
  })

/** What `replayed` says was exercised: its mode and audio, the streams judged and those of them never played, those not played and those due after their leg's media ended. */
const saidOf = (replayed: Replayed): string => {
  const { streams, legs } = replayed.figures
  const never = streams.filter((stream) => stream.played === false).length
  const unplayed = legs.reduce((sum, leg) => sum + leg.unplayed.length, 0)
  const late = legs.reduce((sum, leg) => sum + (leg.ended_before?.length ?? 0), 0)
  return `media replayed in ${replayed.mode} mode, ${replayed.audio} audio: ${streams.length} stream(s) judged, ${never} of them never played; ${unplayed} not played, ${late} due after its leg's media ended`
}

/** The line of a cell asking for `asked` on `found`, its bundle's media report `bundled`. */
export const lineOf = (
  asked: ReadonlyArray<Planes.Plane>,
  found: Pick<LaneView.View, "chain">,
  bundled: Bundled = undefined
): Verification.Verification => {
  const line = { name: LINE, source: Verification.BASE_SOURCES.rig, informative: true }
  const expected = Planes.textOf(asked)
  if (!asked.includes("media")) return { ...line, detail: { expected, seen: expected }, answer: "pass" }
  const alone = { ...line, detail: { expected, seen: Planes.textOf(Planes.SIGNALLING_ONLY) }, answer: "not-checkable" as const }
  if (!found.chain.media) return { ...alone, message: NOT_EXERCISED }
  if (bundled === undefined) return { ...alone, message: NOT_REPLAYED }
  if ("unread" in bundled) return { ...alone, message: bundled.unread }
  return { ...line, detail: { expected, seen: expected }, answer: "pass", message: saidOf(bundled.read) }
}
