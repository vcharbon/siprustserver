/**
 * A cell is addressed by its capture, its run and its own name, and found
 * under its capture's session tree only: a capture whose stem is no segment,
 * a run whose name is not `run<id>`, or a directory whose real path leaves the
 * tree answers 404 on every route that reads a cell (its detail, its kept
 * audio, its traces) and on the study. Each refused address has a bundle
 * planted where its lookup would land, so that each 404 is a refusal.
 */
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { NodeServices } from "@effect/platform-node"
import { Effect } from "effect"
import { afterAll, describe, expect, it } from "vitest"
import * as RunDirs from "../src/run-dirs.ts"
import { values } from "./fixture-pack.ts"
import { fetchBytes, get } from "./server.ts"

const dirs: Array<string> = []
afterAll(() => {
  for (const dir of dirs) fs.rmSync(dir, { recursive: true, force: true })
})

const WAV = new Uint8Array([0x52, 0x49, 0x46, 0x46, 1, 2, 3, 4, 0x57, 0x41, 0x56, 0x45, 9, 8, 7, 6])

const report = {
  mode: "shape",
  audio: "synthetic",
  figures: {
    legs: [],
    streams: [{ stream: 0, from_leg: "A", to_leg: "B", audio: { file: "media/stream-0.wav", starts_after_due_ms: 0, samples: 8, rate: 8000 } }]
  }
}

/** A cell's bundle at `dir`: its case, its report keeping stream 0's file, the file, and one leg's recording. */
const bundle = (dir: string): void => {
  fs.mkdirSync(path.join(dir, "media"), { recursive: true })
  fs.mkdirSync(path.join(dir, "recording"))
  fs.writeFileSync(path.join(dir, "pivot.json"), JSON.stringify({ case: { id: path.basename(dir) } }))
  fs.writeFileSync(path.join(dir, "media.json"), JSON.stringify(report))
  fs.writeFileSync(path.join(dir, "media", "stream-0.wav"), WAV)
  fs.writeFileSync(path.join(dir, "recording", "A.jsonl"), "")
}

/**
 * A session tree under `root/sessions` holding capture `smoke`'s cell
 * `run12/kept`, and a bundle at every place a refused address would reach:
 * `root/run1/c` (stem `..`), `sessions/run1/c` (stem `.` or empty),
 * `sessions/smoke/other/c` (a run not named `run<id>`), and directories
 * outside the tree that a capture, a run and a cell of the tree link to.
 */
const tree = () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "site-lookup-"))
  dirs.push(root)
  const sessions = path.join(root, "sessions")
  bundle(path.join(sessions, "smoke", "run12", "kept"))
  bundle(path.join(root, "run1", "c"))
  bundle(path.join(sessions, "run1", "c"))
  bundle(path.join(sessions, "smoke", "other", "c"))
  bundle(path.join(root, "outside-capture", "run1", "c"))
  fs.symlinkSync(path.join(root, "outside-capture"), path.join(sessions, "linkedcap"))
  bundle(path.join(root, "outside-run", "c"))
  fs.symlinkSync(path.join(root, "outside-run"), path.join(sessions, "smoke", "run13"))
  bundle(path.join(root, "outside-cell"))
  fs.symlinkSync(path.join(root, "outside-cell"), path.join(sessions, "smoke", "run12", "linked-cell"))
  return values({ sessions })
}

/** What each route that reads the cell `capture/run/cell` answers. */
const answers = async (config: ReturnType<typeof values>, capture: string, run: string, cell: string) => ({
  detail: (await get(config, {}, `/api/triage/${capture}/cells/${run}/${cell}`)).status,
  audio: (await fetchBytes(config, `/api/triage/${capture}/cells/${run}/${cell}/audio/0`)).status,
  traces: (await get(config, {}, `/api/triage/${capture}/runs/${run}/cells/${cell}/traces`)).status
})

const REFUSED = { detail: 404, audio: 404, traces: 404 }

describe("the cell a route addresses", () => {
  const config = tree()

  it("is found under its capture's own run", async () => {
    expect(await answers(config, "smoke", "run12", "kept")).toEqual({ detail: 200, audio: 200, traces: 200 })
  })

  it("is refused where the capture's stem is no segment", async () => {
    expect(await answers(config, "...pcap", "run1", "c")).toEqual(REFUSED)
    expect(await answers(config, "..pcap", "run1", "c")).toEqual(REFUSED)
    expect(await answers(config, ".pcap", "run1", "c")).toEqual(REFUSED)
  })

  it("is refused where the run is not named as a run", async () => {
    expect(await answers(config, "smoke", "other", "c")).toEqual(REFUSED)
  })

  it("is refused where a capture, a run or a cell of the tree links outside it", async () => {
    expect(await answers(config, "linkedcap", "run1", "c")).toEqual(REFUSED)
    expect(await answers(config, "smoke", "run13", "c")).toEqual(REFUSED)
    expect(await answers(config, "smoke", "run12", "linked-cell")).toEqual(REFUSED)
  })
})

describe("the lookup of a cell's directory", () => {
  it("takes the cell's name as one segment only", async () => {
    const sessions = tree().triage?.sessions ?? ""
    const dirOf = (cell: string) =>
      Effect.runPromise(RunDirs.cellDirIn(sessions, "smoke", "run12", cell).pipe(Effect.provide(NodeServices.layer)))
    expect(await dirOf("kept")).toBe(path.join(sessions, "smoke", "run12", "kept"))
    expect(await dirOf("..")).toBeUndefined()
    expect(await dirOf(".")).toBeUndefined()
  })
})

describe("the study a capture's stem names", () => {
  it("is refused where that stem is no segment, as a capture the site holds nothing of is", async () => {
    const config = tree()
    const nothingStanding = {
      runs: { standing: () => Effect.succeed(null), forced: () => Effect.succeed(new Map()) },
      cuts: { standing: () => Effect.succeed(null) }
    }
    const study = async (capture: string) => (await get(config, nothingStanding, `/api/triage/${capture}`)).status
    expect(await study("smoke.pcap")).toBe(200)
    for (const capture of ["nothing.pcap", "...pcap", "..pcap", ".pcap"]) expect(await study(capture)).toBe(404)
  })
})
