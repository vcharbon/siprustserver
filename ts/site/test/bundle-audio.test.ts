/**
 * A bundle's kept audio over the site: a stream's file the bundle's own
 * report names, of the shape mode and the synthetic audio, a regular file
 * under the bundle's own `media/`, served whole as `audio/wav`; every request
 * one guard refuses, a bare 404. Each refused bundle differs from the served
 * one in the one thing its guard reads, its file standing on disk.
 */
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import { values } from "./fixture-pack.ts"
import { fetchBytes } from "./server.ts"

const dirs: Array<string> = []
afterAll(() => {
  for (const dir of dirs) fs.rmSync(dir, { recursive: true, force: true })
})

const scratch = (): string => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "site-audio-"))
  dirs.push(dir)
  return dir
}

/** The bytes a kept file holds: a WAV header's first bytes, then samples. */
const WAV = new Uint8Array([0x52, 0x49, 0x46, 0x46, 1, 2, 3, 4, 0x57, 0x41, 0x56, 0x45, 9, 8, 7, 6])

/** A report of the shape mode and the synthetic audio naming stream 0's file; stream 1 judged, no file named. */
const report = (overrides: Record<string, unknown> = {}, file: unknown = "media/stream-0.wav") => ({
  mode: "shape",
  audio: "synthetic",
  figures: {
    legs: [],
    streams: [
      { stream: 0, from_leg: "A", to_leg: "B", audio: { file, starts_after_due_ms: 0, samples: 8, rate: 8000 } },
      { stream: 1, from_leg: "B", to_leg: "A" }
    ]
  },
  ...overrides
})

interface Bundle {
  readonly report?: unknown
  /** The file stream 0's entry names, from the bundle's directory and `outside`'s file, in place of the report's own. */
  readonly names?: (dir: string, outsideFile: string) => string
  /** What stands at `media/`: the bundle's own directory (default), a link to `outside`'s, or nothing. */
  readonly media?: "own" | "linked" | "none"
  /** What stands at `media/stream-0.wav`: the file (default), a link to `outside`'s, a directory, or nothing. */
  readonly file?: "file" | "linked" | "dir" | "none"
  /** The report a link to `outside`'s. */
  readonly linkedReport?: boolean
}

/** A session tree under `smoke`'s run 12, one cell per entry of `cells`, and a directory beside it holding the same files. */
const tree = (cells: Readonly<Record<string, Bundle>>) => {
  const sessions = scratch()
  const outside = scratch()
  fs.mkdirSync(path.join(outside, "media"))
  fs.writeFileSync(path.join(outside, "media", "stream-0.wav"), WAV)
  fs.writeFileSync(path.join(outside, "media.json"), JSON.stringify(report()))
  const outsideFile = path.join(outside, "media", "stream-0.wav")
  const named = new Map<string, string>()
  for (const [name, bundle] of Object.entries(cells)) {
    const dir = path.join(sessions, "smoke", "run12", name)
    fs.mkdirSync(dir, { recursive: true })
    fs.writeFileSync(path.join(dir, "pivot.json"), JSON.stringify({ case: { id: name } }))
    const file = bundle.names?.(dir, outsideFile)
    if (file !== undefined) named.set(name, path.resolve(dir, file))
    const stated = file === undefined ? bundle.report ?? report() : report({}, file)
    if (bundle.linkedReport === true) fs.symlinkSync(path.join(outside, "media.json"), path.join(dir, "media.json"))
    else fs.writeFileSync(path.join(dir, "media.json"), JSON.stringify(stated))
    const media = bundle.media ?? "own"
    if (media === "linked") fs.symlinkSync(path.join(outside, "media"), path.join(dir, "media"))
    if (media !== "own") continue
    fs.mkdirSync(path.join(dir, "media"))
    fs.writeFileSync(path.join(dir, "media", "stream-1.wav"), WAV)
    const at = path.join(dir, "media", "stream-0.wav")
    const standing = bundle.file ?? "file"
    if (standing === "file") fs.writeFileSync(at, WAV)
    if (standing === "linked") fs.symlinkSync(outsideFile, at)
    if (standing === "dir") fs.mkdirSync(at)
  }
  return { sessions, outsideFile, named }
}

const refused = (answer: { readonly status: number; readonly bytes: Uint8Array }) => {
  expect(answer.status).toBe(404)
  expect(answer.bytes.length).toBe(0)
}

describe("a campaign cell's kept audio", () => {
  const { sessions, outsideFile, named } = tree({
    kept: {},
    "not-synthetic": { report: report({ audio: "captured" }) },
    "no-audio-stated": { report: { ...report(), audio: undefined } },
    "not-shape": { report: report({ mode: "exact" }) },
    "leaving-the-bundle": { names: (dir, outside) => `media/../${path.relative(dir, outside)}` },
    absolute: { names: (_dir, outside) => outside },
    "another-name": { report: report({}, "media/stream-1.wav") },
    "stream-twice": {
      report: {
        ...report(),
        figures: { legs: [], streams: [report().figures.streams[0], report().figures.streams[0]] }
      }
    },
    removed: { file: "none" },
    "linked-media": { media: "linked" },
    "linked-file": { file: "linked" },
    "a-directory": { file: "dir" },
    "linked-report": { linkedReport: true }
  })
  const config = values({ sessions })
  const audio = (cell: string, stream: string, headers?: Record<string, string>) =>
    fetchBytes(config, `/api/triage/smoke/cells/run12/${cell}/audio/${stream}`, headers)

  it("serves the file the report names, whole, as audio/wav with its length and a validator", async () => {
    const answer = await audio("kept", "0")
    expect(answer.status).toBe(200)
    expect(answer.headers["content-type"]).toBe("audio/wav")
    expect(answer.headers["content-length"]).toBe(String(WAV.length))
    expect(answer.headers["cache-control"]).toBe("no-cache")
    expect([...answer.bytes]).toEqual([...WAV])
    const again = await audio("kept", "0", { "if-none-match": answer.headers["etag"] ?? "" })
    expect(again.status).toBe(304)
    expect(again.bytes.length).toBe(0)
  })

  it("refuses a stream the report names no file of, its file on disk all the same", async () => {
    refused(await audio("kept", "1"))
    refused(await audio("kept", "2"))
    refused(await audio("another-name", "0"))
    refused(await audio("stream-twice", "0"))
  })

  it("refuses a report whose audio is not the synthetic one, or whose mode is not the shape mode", async () => {
    refused(await audio("not-synthetic", "0"))
    refused(await audio("no-audio-stated", "0"))
    refused(await audio("not-shape", "0"))
  })

  it("refuses a named path leaving the bundle's media directory, the file at its end on disk", async () => {
    expect(named.get("leaving-the-bundle")).toBe(outsideFile)
    expect(named.get("absolute")).toBe(outsideFile)
    expect(fs.existsSync(outsideFile)).toBe(true)
    refused(await audio("leaving-the-bundle", "0"))
    refused(await audio("absolute", "0"))
  })

  it("follows no link: neither a linked media directory, a linked file nor a linked report", async () => {
    refused(await audio("linked-media", "0"))
    refused(await audio("linked-file", "0"))
    refused(await audio("linked-report", "0"))
  })

  it("refuses a named file the bundle no longer holds, and a directory at its name", async () => {
    refused(await audio("removed", "0"))
    refused(await audio("a-directory", "0"))
  })

  it("refuses a stream that is not digits, and a cell the study does not name", async () => {
    for (const stream of ["x", "-1", "1e0", "0x0", "0.0", " 0", "1234567890"]) refused(await audio("kept", stream))
    refused(await audio("nowhere", "0"))
  })
})

describe("a run's kept audio", () => {
  it("serves a run bundle's file through the run root's link to the bundle, and refuses what a cell's would", async () => {
    const { sessions } = tree({ kept: {}, "not-synthetic": { report: report({ audio: "captured" }) }, removed: { file: "none" } })
    const linked = scratch()
    for (const name of ["kept", "not-synthetic", "removed"]) {
      fs.symlinkSync(path.join(sessions, "smoke", "run12", name), path.join(linked, name))
    }
    const config = { ...values(), runRoots: [{ id: "replays", label: "Replays", path: linked }] }
    const audio = (run: string, stream: string) => fetchBytes(config, `/api/runs/replays~${run}/audio/${stream}`)
    const kept = await audio("kept", "0")
    expect(kept.status).toBe(200)
    expect(kept.headers["content-type"]).toBe("audio/wav")
    expect([...kept.bytes]).toEqual([...WAV])
    refused(await audio("kept", "1"))
    refused(await audio("not-synthetic", "0"))
    refused(await audio("removed", "0"))
    refused(await audio("nowhere", "0"))
  })
})
