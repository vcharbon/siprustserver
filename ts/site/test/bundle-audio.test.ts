/**
 * A bundle's kept audio over the site: a stream's file the bundle's own
 * report names, of the shape mode and the synthetic audio, a regular file of
 * one name under the bundle's own `media/`, reached through no link, served
 * whole as `audio/wav`; every request one guard refuses, a bare 404. Each
 * refused bundle differs from the served one in the one thing its guard
 * reads, its file standing on disk.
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
  /**
   * What stands at `media/stream-0.wav`: the file (default), a link to
   * `outside`'s, a link to its sibling `stream-1.wav`, a second name of a file
   * outside the bundle (a hard link), a directory, or nothing.
   */
  readonly file?: "file" | "linked" | "sibling" | "hard" | "dir" | "none"
  /** The report a link to `outside`'s, or a second name of it. */
  readonly linkedReport?: "soft" | "hard"
  /** Spaces appended to the report, past what a report may weigh. */
  readonly padded?: number
}

/** What a file outside every bundle holds, that a second name inside one may reach. */
const ELSEWHERE = new TextEncoder().encode("not the kept audio")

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
    const reportAt = path.join(dir, "media.json")
    if (bundle.linkedReport === "soft") fs.symlinkSync(path.join(outside, "media.json"), reportAt)
    else if (bundle.linkedReport === "hard") fs.linkSync(path.join(outside, "media.json"), reportAt)
    else fs.writeFileSync(reportAt, JSON.stringify(stated) + " ".repeat(bundle.padded ?? 0))
    const media = bundle.media ?? "own"
    if (media === "linked") fs.symlinkSync(path.join(outside, "media"), path.join(dir, "media"))
    if (media !== "own") continue
    fs.mkdirSync(path.join(dir, "media"))
    fs.writeFileSync(path.join(dir, "media", "stream-1.wav"), WAV)
    const at = path.join(dir, "media", "stream-0.wav")
    const standing = bundle.file ?? "file"
    if (standing === "file") fs.writeFileSync(at, WAV)
    if (standing === "linked") fs.symlinkSync(outsideFile, at)
    if (standing === "sibling") fs.symlinkSync("stream-1.wav", at)
    if (standing === "dir") fs.mkdirSync(at)
    if (standing === "hard") {
      const elsewhere = path.join(outside, `${name}.bin`)
      fs.writeFileSync(elsewhere, ELSEWHERE)
      fs.linkSync(elsewhere, at)
    }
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
    "linked-sibling": { file: "sibling" },
    "second-name": { file: "hard" },
    "a-directory": { file: "dir" },
    "linked-report": { linkedReport: "soft" },
    "second-name-report": { linkedReport: "hard" },
    "heavy-report": { padded: 64 * 1024 * 1024 },
    "ten-digits": {
      report: {
        ...report(),
        figures: { legs: [], streams: [{ stream: 1234567890, audio: { file: "media/stream-1234567890.wav", starts_after_due_ms: 0, samples: 8, rate: 8000 } }] }
      }
    }
  })
  const run = path.join(sessions, "smoke", "run12")
  fs.writeFileSync(path.join(run, "ten-digits", "media", "stream-1234567890.wav"), WAV)
  fs.symlinkSync(path.join(run, "kept"), path.join(run, "linked-cell"))
  fs.symlinkSync(run, path.join(sessions, "smoke", "run14"))
  fs.symlinkSync(path.join(sessions, "smoke"), path.join(sessions, "linked-capture"))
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
    const stale = await audio("kept", "0", { "if-none-match": "\"0-0\"" })
    expect(stale.status).toBe(200)
    expect([...stale.bytes]).toEqual([...WAV])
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

  it("follows no link: neither a linked media directory, a linked file, one linked to its sibling, nor a linked report", async () => {
    refused(await audio("linked-media", "0"))
    refused(await audio("linked-file", "0"))
    refused(await audio("linked-sibling", "0"))
    refused(await audio("linked-report", "0"))
  })

  it("reaches the cell through no link: neither a linked cell, a linked run nor a linked capture of the tree", async () => {
    refused(await fetchBytes(config, "/api/triage/smoke/cells/run12/linked-cell/audio/0"))
    refused(await fetchBytes(config, "/api/triage/smoke/cells/run14/kept/audio/0"))
    refused(await fetchBytes(config, "/api/triage/linked-capture/cells/run12/kept/audio/0"))
  })

  it("serves no file or report of a second name, whose other name may stand outside the bundle", async () => {
    refused(await audio("second-name", "0"))
    refused(await audio("second-name-report", "0"))
  })

  it("refuses a report past what a report may weigh, whole and valid all the same", async () => {
    refused(await audio("heavy-report", "0"))
  })

  it("refuses a named file the bundle no longer holds, and a directory at its name", async () => {
    refused(await audio("removed", "0"))
    refused(await audio("a-directory", "0"))
  })

  it.skipIf(!fs.existsSync("/proc/self/fd"))("leaves no file open, whether it serves, revalidates or refuses", async () => {
    const open = () => fs.readdirSync("/proc/self/fd").length
    await audio("kept", "0")
    const before = open()
    const etag = (await audio("kept", "0")).headers["etag"] ?? ""
    for (let round = 0; round < 10; round++) {
      await audio("kept", "0")
      await audio("kept", "0", { "if-none-match": etag })
      await audio("another-name", "0")
      await audio("second-name", "0")
    }
    await new Promise((resolve) => setTimeout(resolve, 100))
    expect(open()).toBeLessThanOrEqual(before)
  })

  it("names each file by one stream index only, and refuses a cell the study does not name", async () => {
    for (const stream of ["x", "-1", "1e0", "0x0", "0.0", " 0", "00", "01", "000000000", "1234567890"]) {
      refused(await audio("kept", stream))
    }
    refused(await audio("ten-digits", "1234567890"))
    refused(await audio("nowhere", "0"))
  })
})

describe("a run's kept audio", () => {
  it("serves a run bundle's file through the run root's link to the bundle, and refuses what a cell's would", async () => {
    const { sessions } = tree({
      kept: {},
      "not-synthetic": { report: report({ audio: "captured" }) },
      removed: { file: "none" },
      "linked-media": { media: "linked" },
      "second-name": { file: "hard" }
    })
    const linked = scratch()
    for (const name of ["kept", "not-synthetic", "removed", "linked-media", "second-name"]) {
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
    refused(await audio("linked-media", "0"))
    refused(await audio("second-name", "0"))
    refused(await audio("nowhere", "0"))
  })
})
