/**
 * One stream's kept audio, the WAV file a run bundle keeps of what the
 * stream's listener heard: `GET /api/triage/<capture>/cells/<run>/<cell>/audio/<stream>`
 * for a campaign cell, `GET /api/runs/<id>/audio/<stream>` for a run.
 *
 * The route is the last guard between a bundle and a browser, and serves
 * nothing it does not establish itself: a stream index of digits; the
 * bundle's own `media.json`, a regular file, stating the shape mode and the
 * synthetic audio; the one entry of `figures.streams` of that index naming its
 * file as `media/stream-<index>.wav`; that file a regular one whose real path
 * is that name under the bundle's real directory, so that neither a linked
 * `media/` nor a linked file is followed. Every other request, a file the
 * report names and the bundle no longer holds included, is a 404 with no
 * body. A file is revalidated by its validator, never held as immutable: a
 * run's page names the latest replay of its case.
 */
import { Effect, Layer } from "effect"
import { FileSystem } from "effect/FileSystem"
import { Etag, HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/unstable/http"
import * as path from "node:path"
import { MEDIA_FILE } from "./bundle-media.ts"
import { Catalog } from "./catalog.ts"
import { TriageCatalog } from "./triage.ts"

/** The bundle's directory of kept audio. */
export const AUDIO_DIR = "media"

/** The bytes of a report read at most. */
const REPORT_MAX_BYTES = 64 * 1024 * 1024

const notFound = HttpServerResponse.empty({ status: 404 })

const record = (value: unknown): Record<string, unknown> | undefined =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : undefined

/** The stream index `text` states: digits alone, a safe integer; undefined for anything else. */
export const streamIndexOf = (text: string | undefined): number | undefined => {
  if (text === undefined || !/^\d{1,9}$/.test(text)) return undefined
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

/** `at`'s real path where it resolves and is a regular file; undefined otherwise. */
const regularFile = (at: string) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem
    const real = yield* fs.realPath(at)
    const info = yield* fs.stat(real)
    return info.type === "File" ? { real, info } : undefined
  }).pipe(Effect.orElseSucceed(() => undefined))

/** The response serving stream `streamText`'s kept file of the bundle at `dir`; a bare 404 where any guard fails. */
export const serveStreamAudio = (dir: string, streamText: string | undefined) =>
  Effect.gen(function*() {
    const index = streamIndexOf(streamText)
    if (index === undefined) return notFound
    const fs = yield* FileSystem
    const bundle = yield* fs.realPath(dir).pipe(Effect.orElseSucceed(() => undefined))
    if (bundle === undefined) return notFound
    const reportAt = path.join(bundle, MEDIA_FILE)
    const report = yield* regularFile(reportAt)
    if (report === undefined || report.real !== reportAt || Number(report.info.size) > REPORT_MAX_BYTES) return notFound
    const text = yield* fs.readFileString(report.real).pipe(Effect.orElseSucceed(() => undefined))
    if (text === undefined) return notFound
    const parsed = yield* Effect.try(() => JSON.parse(text) as unknown).pipe(Effect.orElseSucceed(() => undefined))
    const name = namedFile(parsed, index)
    if (name === undefined) return notFound
    const wanted = path.join(bundle, name)
    const file = yield* regularFile(wanted)
    if (file === undefined || file.real !== wanted || path.dirname(file.real) !== path.join(bundle, AUDIO_DIR)) return notFound
    const etag = Etag.toString(yield* (yield* Etag.Generator).fromFileInfo(file.info))
    const headers = { "content-type": "audio/wav", "cache-control": "no-cache", etag }
    const asked = (yield* HttpServerRequest.HttpServerRequest).headers["if-none-match"]
    if (asked === etag) return HttpServerResponse.empty({ status: 304, headers })
    return yield* HttpServerResponse.file(file.real, { headers }).pipe(Effect.orElseSucceed(() => notFound))
  }).pipe(Effect.provide(Etag.layer), Effect.catchCause(() => Effect.succeed(notFound)))

export const layer = Layer.unwrap(
  Effect.gen(function*() {
    const triage = yield* TriageCatalog.Service
    const catalog = yield* Catalog.Service
    const fs = yield* FileSystem
    const ofCell = Effect.gen(function*() {
      const { capture, session, cell, stream } = yield* HttpRouter.params
      if (capture === undefined || session === undefined || cell === undefined) return notFound
      const dir = yield* triage.cellDir(capture, session, cell).pipe(Effect.orElseSucceed(() => undefined))
      return dir === undefined ? notFound : yield* serveStreamAudio(dir, stream)
    })
    const ofRun = Effect.gen(function*() {
      const { id, stream } = yield* HttpRouter.params
      if (id === undefined) return notFound
      const dir = yield* catalog.runDir(id).pipe(Effect.orElseSucceed(() => undefined))
      return dir === undefined ? notFound : yield* serveStreamAudio(dir, stream)
    })
    const provided = <A, E, R>(serve: Effect.Effect<A, E, R>) =>
      serve.pipe(Effect.provideService(FileSystem, fs), Effect.catchCause(() => Effect.succeed(notFound)))
    return Layer.mergeAll(
      HttpRouter.add("GET", "/api/triage/:capture/cells/:session/:cell/audio/:stream", provided(ofCell)),
      HttpRouter.add("GET", "/api/runs/:id/audio/:stream", provided(ofRun))
    )
  })
)

export * as BundleAudio from "./bundle-audio.ts"
