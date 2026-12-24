/**
 * Forgetting captures by pattern, against a real postgres and a store on disk:
 * a pattern takes the directories that hold an ingest record; any other one it
 * matches is named and left, and goes by its exact name alone. The suite
 * builds and drops its OWN database (`@sip/store/test-server`).
 */
import { Citations, Client, Cuts, Forget as Rows, Resolver, Runs, Sessions } from "@sip/store"
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import { NodeServices } from "@effect/platform-node"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import * as Extraction from "../../src/deployment/extraction.js"
import * as Forget from "../../src/housekeeping/forget.js"

const SCRATCH = await scratch("corpus_forget_test")
const root = fs.mkdtempSync(path.join(os.tmpdir(), "forget-test-"))
const corpus = path.join(root, "artifacts")
const sessions = path.join(root, "sessions")

beforeAll(async () => {
  if (!served) return
  await fresh(SCRATCH)
  await on(SCRATCH, migrated)
})

afterAll(async () => {
  fs.rmSync(root, { recursive: true, force: true })
  if (served) await drop(SCRATCH)
})

const services = Layer.mergeAll(Rows.layer, Citations.layer, Resolver.layer, Runs.layer, Cuts.layer, Extraction.layer).pipe(
  Layer.provideMerge(Layer.mergeAll(Client.layerFromUrl(urlFor(SCRATCH)), Sessions.layer(sessions), NodeServices.layer))
)

const request = (names: ReadonlyArray<string>, patterns: ReadonlyArray<RegExp>): Forget.ApplyRequest => ({
  paths: { corpus, sessions, census: root, registry: root, repoRoot: root },
  names,
  patterns,
  citations: [],
  population: false,
  graceHours: 0
})

const directory = (name: string, file: string, content: string) => {
  fs.mkdirSync(path.join(corpus, name), { recursive: true })
  fs.writeFileSync(path.join(corpus, name, file), content)
}

/** A capture as the ingest leaves it, as far as a forget reads it. */
const capture = (name: string) =>
  directory(name, "ingest.json", JSON.stringify({ capture: name, pcaps: [], extractor: "x", ingestedAt: "2026-01-01T00:00:00Z" }))

describe.skipIf(!served)("forgetting by pattern", () => {
  it("takes the captures it matches, and names and leaves a directory with no ingest record", async () => {
    capture("kept.pcap")
    capture("old.pcap")
    directory("lab-runs", "report.json", "{}")
    const done = await Effect.runPromise(Forget.apply(request([], [/^(?!kept)/])).pipe(Effect.provide(services)))
    expect(done.plan.store.captures).toEqual(["old.pcap"])
    expect(Forget.lines(done.plan)).toContain("[forget] lab-runs: matched, but no capture (no ingest.json): left in place")
    expect(fs.readdirSync(corpus).sort()).toEqual(["kept.pcap", "lab-runs"])

    await Effect.runPromise(Forget.apply(request(["lab-runs"], [])).pipe(Effect.provide(services)))
    expect(fs.readdirSync(corpus), "its exact name takes it").toEqual(["kept.pcap"])
  })
})
