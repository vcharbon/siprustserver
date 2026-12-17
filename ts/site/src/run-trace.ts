/**
 * The RECORDED TRACES of one cell: the files of its bundle that hold what went
 * over the wire, listed, and the bytes of one of them.
 *
 * A trace is addressed by the name this listing gave it — a path relative to
 * the cell directory — and a name the listing does not hold is a 404, so no
 * request can address a file outside the bundle.
 *
 * A cell whose bundle holds a per-leg recording and no pcap of its lane's also
 * lists `recording.pcapng`: a capture generated from the recording on each
 * read (`recorded-datagrams.ts`), stored nowhere, served for download under
 * the cell's name.
 */
import { Bundle, Wire } from "@sip/contracts"
import { Effect, Layer } from "effect"
import * as Context from "effect/Context"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"
import * as Schema from "effect/Schema"
import { NotFound } from "./catalog.ts"
import { ViewerConfig } from "./config.ts"
import { Pcapng } from "./pcapng.ts"
import { RecordedDatagrams } from "./recorded-datagrams.ts"
import { areSegments } from "./segment.ts"
import * as RunDirs from "./run-dirs.ts"
import { captureStem } from "./triage.ts"

/** One recorded trace of a cell, as the bundle holds it. */
export interface Trace {
  /** The file's path inside the cell directory: what the read takes back. */
  readonly file: string
  /** The file's size; a generated trace's as generated, 0 where it cannot be (its read says why). */
  readonly bytes: number
  /** What the file records: `sip` per-leg wire, `http` the served exchanges, `pcap` a capture, `log` a SUT log the lane kept. */
  readonly kind: "sip" | "http" | "pcap" | "log"
}

/** A trace's bytes, and how a download names and types them where it is served as one. */
export interface Served {
  readonly bytes: Uint8Array
  readonly download?: { readonly filename: string; readonly contentType: string }
}

/** A generated trace whose sources do not make one: the reason. */
export class Unreadable extends Schema.TaggedError<Unreadable>()("RunTrace.Unreadable", {
  id: Schema.String,
  reason: Schema.String
}) {}

export interface Interface {
  /** Every trace of one cell, in name order; a cell with none answers []. */
  readonly list: (
    capture: string,
    run: string,
    cell: string
  ) => Effect.Effect<readonly Trace[], NotFound>
  /** One trace's bytes, by the name the listing gave it; a generated one that cannot be made is `Unreadable`. */
  readonly read: (
    capture: string,
    run: string,
    cell: string,
    file: string
  ) => Effect.Effect<Served, NotFound | Unreadable>
}

export class Service extends Context.Service<Service, Interface>()("@sip/site/RunTrace") {}

/** The bundle file holding the run's served HTTP exchanges. */
const HTTP_FILE = "http.json"

/** The capture generated from the per-leg recording. */
const GENERATED_PCAP = "recording.pcapng"

/** A pcap suffix a lane may have left beside the bundle. */
const PCAP = /\.(pcap|pcapng)(\.gz)?$/

/** A log a lane kept in the bundle (the SUT's own, over the cell's batch). */
const LOG = /\.log$/

/** A per-leg recording file, its leg the name. */
const RECORDING = /^(.+)\.jsonl$/

/** What a failure says: its message, else its text. */
const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error))

/** One listed trace before its size is read: generated or a file of the bundle. */
interface Entry {
  readonly file: string
  readonly kind: Trace["kind"]
  readonly generated: boolean
}

export const layer = Layer.effect(
  Service,
  Effect.gen(function*() {
    const fs = yield* FileSystem
    const path = yield* Path
    const config = yield* ViewerConfig.Service

    const listDir = (dir: string) =>
      fs.readDirectory(dir).pipe(Effect.orElseSucceed(() => [] as string[]))

    const sizeOf = (file: string) =>
      fs.stat(file).pipe(
        Effect.map((info) => Number(info.size)),
        Effect.orElseSucceed(() => undefined)
      )

    /** Where a cell's bundle is, or nothing where the address is not one. */
    const cellDir = Effect.fn("RunTrace.cellDir")(function*(
      capture: string,
      run: string,
      cell: string
    ) {
      const triage = config.triage
      if (triage === undefined || !areSegments(capture, run, cell)) {
        return yield* new NotFound({ id: `${capture}/${run}/${cell}` })
      }
      const runDir = yield* RunDirs.runDirOf(path.join(triage.sessions, captureStem(capture)), run).pipe(
        Effect.provideService(FileSystem, fs),
        Effect.provideService(Path, path)
      )
      const dir = path.join(runDir, cell)
      const held = yield* fs.stat(dir).pipe(
        Effect.map((info) => info.type === "Directory"),
        Effect.orElseSucceed(() => false)
      )
      return held ? dir : yield* new NotFound({ id: `${capture}/${run}/${cell}` })
    })

    /** The recorded legs of a cell's bundle, in name order. */
    const legsOf = (dir: string) =>
      listDir(path.join(dir, "recording")).pipe(
        Effect.map((files) => files.flatMap((file) => RECORDING.exec(file)?.slice(1, 2) ?? []).sort())
      )

    const entriesOf = Effect.fn("RunTrace.entries")(function*(dir: string) {
      const entries: Entry[] = (yield* legsOf(dir)).map((leg) => ({
        file: `recording/${leg}.jsonl`,
        kind: "sip",
        generated: false
      }))
      const recorded = entries.length > 0
      entries.push({ file: HTTP_FILE, kind: "http", generated: false })
      for (const entry of (yield* listDir(dir)).sort()) {
        if (PCAP.test(entry)) entries.push({ file: entry, kind: "pcap", generated: false })
        else if (LOG.test(entry)) entries.push({ file: entry, kind: "log", generated: false })
      }
      if (recorded && !entries.some((entry) => entry.kind === "pcap")) {
        entries.push({ file: GENERATED_PCAP, kind: "pcap", generated: true })
      }
      return entries
    })

    /**
     * The capture of a cell's recording, from its recording, run config, timing
     * and document; `Unreadable` as `id`, its reason naming the file (and the
     * recording line) that does not make one. Each line's wire bytes are read
     * as the line is decoded, so bytes that do not decode name their line too.
     */
    const generatedPcap = Effect.fn("RunTrace.generatedPcap")(function*(id: string, dir: string) {
      const unreadable = (where: string) => (error: unknown) => new Unreadable({ id, reason: `${where}: ${messageOf(error)}` })
      const text = (file: string) => fs.readFileString(path.join(dir, file)).pipe(Effect.mapError(unreadable(file)))
      const json = (file: string) =>
        text(file).pipe(
          Effect.flatMap((body) => Effect.try({ try: () => JSON.parse(body) as unknown, catch: unreadable(file) }))
        )
      const legs = new Map<string, ReadonlyArray<Bundle.RecordedMessage>>()
      for (const leg of yield* legsOf(dir)) {
        const file = `recording/${leg}.jsonl`
        const messages: Array<Bundle.RecordedMessage> = []
        for (const [at, line] of (yield* text(file)).split("\n").entries()) {
          if (line.trim().length === 0) continue
          const where = `${file} line ${at + 1}`
          const parsed = yield* Effect.try({ try: () => JSON.parse(line) as unknown, catch: unreadable(where) })
          const message = yield* Bundle.decodeRecordedMessage(parsed).pipe(Effect.mapError(unreadable(where)))
          yield* Effect.try({ try: () => Wire.datagramOf(message), catch: unreadable(where) })
          messages.push(message)
        }
        legs.set(leg, messages)
      }
      const runConfig = yield* json("run-config.json").pipe(
        Effect.flatMap((config) => Bundle.decodeRunConfig(config).pipe(Effect.mapError(unreadable("run-config.json"))))
      )
      const timing = yield* json("timing.json").pipe(
        Effect.flatMap(Bundle.decodeRunTiming),
        Effect.orElseSucceed(() => undefined)
      )
      const seating = yield* json("pivot.json").pipe(
        Effect.flatMap(Schema.decodeUnknownEffect(RecordedDatagrams.Seating)),
        Effect.orElseSucceed(() => ({ legs: [], actors: [] }))
      )
      const datagrams = RecordedDatagrams.datagramsOf({
        legs,
        config: runConfig,
        timing,
        endpointOfLeg: RecordedDatagrams.endpointOfLegOf(seating)
      })
      return yield* Pcapng.encode(datagrams).pipe(Effect.mapError(unreadable("recording")))
    })

    const list = Effect.fn("RunTrace.list")(function*(
      capture: string,
      run: string,
      cell: string
    ) {
      const dir = yield* cellDir(capture, run, cell)
      const found: Trace[] = []
      for (const entry of yield* entriesOf(dir)) {
        const bytes = entry.generated
          ? yield* generatedPcap(`${capture}/${run}/${cell}/${entry.file}`, dir).pipe(
            Effect.map((pcap) => pcap.length),
            Effect.orElseSucceed(() => 0)
          )
          : yield* sizeOf(path.join(dir, entry.file))
        if (bytes !== undefined) found.push({ file: entry.file, bytes, kind: entry.kind })
      }
      return found
    })

    const read = Effect.fn("RunTrace.read")(function*(
      capture: string,
      run: string,
      cell: string,
      file: string
    ) {
      const id = `${capture}/${run}/${cell}/${file}`
      const dir = yield* cellDir(capture, run, cell)
      const entry = (yield* entriesOf(dir)).find((one) => one.file === file)
      if (entry === undefined) return yield* new NotFound({ id })
      if (entry.generated) {
        return {
          bytes: yield* generatedPcap(id, dir),
          download: { filename: `${cell}.pcapng`, contentType: Pcapng.CONTENT_TYPE }
        } satisfies Served
      }
      return {
        bytes: yield* fs.readFile(path.join(dir, file)).pipe(Effect.mapError(() => new NotFound({ id })))
      } satisfies Served
    })

    return Service.of({ list, read })
  })
)

export * as RunTrace from "./run-trace.ts"
