/**
 * One stream's kept audio, the WAV file a run bundle keeps of what the
 * stream's listener heard: `GET /api/triage/<capture>/cells/<run>/<cell>/audio/<stream>`
 * for a campaign cell, `GET /api/runs/<id>/audio/<stream>` for a run.
 *
 * The route is the last guard between a bundle and a browser, and serves
 * nothing it does not establish itself: a stream index of digits with no
 * leading zero; a campaign cell reached from the session tree through no link
 * (a run through its run root's own link only); the bundle's own
 * `media.json`, read as the bundle's own file (`./own-file.ts`) and stating
 * the shape mode and the synthetic audio; the one entry of `figures.streams`
 * of that index naming its file as `media/stream-<index>.wav`; that file
 * opened as the bundle's own and served from the handle checked. Every other
 * request, a file the report names and the bundle no longer holds included,
 * is a 404 with no body. A file is revalidated by its validator, never held as
 * immutable: a run's page names the latest replay of its case.
 */
import { Effect, Layer } from "effect"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/unstable/http"
import * as path from "node:path"
import { MEDIA_FILE } from "./bundle-media.ts"
import { Catalog } from "./catalog.ts"
import { ViewerConfig } from "./config.ts"
import * as OwnFile from "./own-file.ts"
import * as RunDirs from "./run-dirs.ts"
import { TriageCatalog } from "./triage.ts"

/** The bundle's directory of kept audio. */
export const AUDIO_DIR = "media"

/** The bytes of a report read at most. */
export const REPORT_MAX_BYTES = 64 * 1024 * 1024

const notFound = HttpServerResponse.empty({ status: 404 })

const record = (value: unknown): Record<string, unknown> | undefined =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : undefined

/** The stream index `text` states: `0`, or digits with no leading zero, nine at most; undefined for anything else. */
export const streamIndexOf = (text: string | undefined): number | undefined => {
  if (text === undefined || !/^(0|[1-9]\d{0,8})$/.test(text)) return undefined
  return Number(text)
}

/**
 * The file `report` names for stream `index`, as a path relative to its
 * bundle: only where the report states the shape mode and the synthetic
 * audio, holds exactly one stream entry of that index, and that entry's
 * `audio.file` is `media/stream-<index>.wav` exactly.
 */
export const namedFile = (report: unknown, index: number): string | undefined => {
  const media = record(report)
  if (media === undefined || media["mode"] !== "shape" || media["audio"] !== "synthetic") return undefined
  const streams = record(media["figures"])?.["streams"]
  if (!Array.isArray(streams)) return undefined
  const entries = streams.filter((entry) => record(entry)?.["stream"] === index)
  if (entries.length !== 1) return undefined
  const file = record(record(entries[0])?.["audio"])?.["file"]
  const expected = `${AUDIO_DIR}/stream-${index}.wav`
  return file === expected ? expected : undefined
}

/** The file the report of the bundle whose real directory is `bundle` names for stream `index`, as a path under it. */
const reportedFile = (bundle: string, index: number) =>
  Effect.gen(function*() {
    const report = yield* OwnFile.openOwn(path.join(bundle, MEDIA_FILE))
    if (report === undefined) return undefined
    const text = yield* OwnFile.readText(report, REPORT_MAX_BYTES).pipe(Effect.ensuring(OwnFile.close(report)))
    if (text === undefined) return undefined
    const parsed = yield* Effect.try(() => JSON.parse(text) as unknown).pipe(Effect.orElseSucceed(() => undefined))
    const name = namedFile(parsed, index)
    return name === undefined ? undefined : path.join(bundle, name)
  })

/** The response serving stream `streamText`'s kept file of the bundle at `dir`; a bare 404 where any guard fails. */
export const serveStreamAudio = (dir: string, streamText: string | undefined) =>
  Effect.gen(function*() {
    const index = streamIndexOf(streamText)
    if (index === undefined) return notFound
    const bundle = yield* (yield* FileSystem).realPath(dir).pipe(Effect.orElseSucceed(() => undefined))
    if (bundle === undefined) return notFound
    const wanted = yield* reportedFile(bundle, index)
    if (wanted === undefined) return notFound
    const asked = (yield* HttpServerRequest.HttpServerRequest).headers["if-none-match"]
    return yield* Effect.uninterruptible(Effect.gen(function*() {
      const file = yield* OwnFile.openOwn(wanted)
      if (file === undefined) return notFound
      const etag = `"${file.size.toString(16)}-${file.mtimeMs.toString(16)}"`
      const headers = { "content-type": "audio/wav", "cache-control": "no-cache", etag }
      if (asked === etag) {
        yield* OwnFile.close(file)
        return HttpServerResponse.empty({ status: 304, headers })
      }
      return HttpServerResponse.raw(OwnFile.bodyOf(file), { headers: { ...headers, "content-length": String(file.size) } })
    }))
  }).pipe(Effect.catchCause(() => Effect.succeed(notFound)))

export const layer = Layer.unwrap(
  Effect.gen(function*() {
    const triage = yield* TriageCatalog.Service
    const catalog = yield* Catalog.Service
    const config = yield* ViewerConfig.Service
    const fs = yield* FileSystem
    const paths = yield* Path
    const ofCell = Effect.gen(function*() {
      const { capture, session, cell, stream } = yield* HttpRouter.params
      const sessions = config.triage?.sessions
      if (capture === undefined || session === undefined || cell === undefined || sessions === undefined) return notFound
      const dir = yield* triage.cellDir(capture, session, cell).pipe(Effect.orElseSucceed(() => undefined))
      if (dir === undefined || !(yield* RunDirs.reachedThroughNoLink(sessions, dir))) return notFound
      return yield* serveStreamAudio(dir, stream)
    })
    const ofRun = Effect.gen(function*() {
      const { id, stream } = yield* HttpRouter.params
      if (id === undefined) return notFound
      const dir = yield* catalog.runDir(id).pipe(Effect.orElseSucceed(() => undefined))
      return dir === undefined ? notFound : yield* serveStreamAudio(dir, stream)
    })
    const provided = <A, E, R>(serve: Effect.Effect<A, E, R>) =>
      serve.pipe(
        Effect.provideService(FileSystem, fs),
        Effect.provideService(Path, paths),
        Effect.catchCause(() => Effect.succeed(notFound))
      )
    return Layer.mergeAll(
      HttpRouter.add("GET", "/api/triage/:capture/cells/:session/:cell/audio/:stream", provided(ofCell)),
      HttpRouter.add("GET", "/api/runs/:id/audio/:stream", provided(ofRun))
    )
  })
)

export * as BundleAudio from "./bundle-audio.ts"
