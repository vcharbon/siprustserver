/**
 * The audio a run keeps: under `failing`, once the cells' status is final,
 * the WAV files of every bundle of a cell whose final status (as its stored
 * lines read it) passes are removed, with stated differences or none; those
 * of a cell that failed, errored or is still verifying are kept, and nothing
 * else of a bundle touched, a `media/` that is a link never followed; under
 * `all` and `none`, nothing is removed.
 */
import { NodeServices } from "@effect/platform-node"
import type { Verification } from "@sip/contracts"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import type { Cell, CellResult } from "../src/cell.js"
import { isLevel, type Level, prune, prunedOf } from "../src/kept-audio.js"

const root = fs.mkdtempSync(path.join(os.tmpdir(), "runner-kept-audio-"))
afterAll(() => fs.rmSync(root, { recursive: true, force: true }))

/** A bundle `name` holding `media.json` and the kept audio of two streams, with a file of another name beside them. */
const bundle = (name: string): string => {
  const dir = path.join(root, name)
  fs.mkdirSync(path.join(dir, "media"), { recursive: true })
  fs.writeFileSync(path.join(dir, "media.json"), "{}")
  for (const file of ["stream-0.wav", "stream-1.wav"]) fs.writeFileSync(path.join(dir, "media", file), "RIFF")
  return dir
}

const line = (name: string, answer: Verification.Answer, stated?: true): Verification.Verification => ({
  name,
  source: "rig",
  answer,
  ...(stated === undefined ? {} : { stated })
})

/**
 * A result of `status`, its kept bundle `kept`, the lines its lane answered
 * `answered` where any, and an earlier attempt's bundle `earlier` where one
 * is named.
 */
const result = (
  status: CellResult["status"],
  kept: string,
  options: { readonly earlier?: string; readonly answered?: ReadonlyArray<Verification.Verification> } = {}
): CellResult<Cell> =>
  ({
    status,
    cell: { ref: "cases/a", subcase: "s" },
    message: status === "pass" ? "" : status,
    checks: [],
    bundle: kept,
    ...(options.answered === undefined ? {} : { answered: options.answered }),
    attempts: options.earlier === undefined
      ? undefined
      : [{ bundle: options.earlier, status: "failure", kept: false }, { bundle: kept, status, kept: true }]
  }) as unknown as CellResult<Cell>

/** The files under `dir`, relative, sorted. */
const filesOf = (dir: string): ReadonlyArray<string> =>
  (fs.readdirSync(dir, { recursive: true }) as Array<string>).sort()

const pruned = (level: Level | undefined, results: ReadonlyArray<CellResult<Cell>>) =>
  Effect.runPromise(prune(level, [], results).pipe(Effect.provide(NodeServices.layer)))

const ALL = ["media", "media.json", path.join("media", "stream-0.wav"), path.join("media", "stream-1.wav")]

describe("kept audio", () => {
  it("removes every bundle's audio of a cell whose final status passes, under failing alone", async () => {
    const passed = bundle("passed")
    const retried = bundle("retried")
    const earlier = bundle("retried-attempt-1")
    const failed = bundle("failed")
    const errored = bundle("errored")
    const results = [
      result("pass", passed),
      result("pass", retried, { earlier }),
      result("failure", failed),
      result("error", errored)
    ]
    await pruned("failing", results)
    for (const dir of [passed, retried, earlier]) expect(filesOf(dir), dir).toEqual(["media.json"])
    for (const dir of [failed, errored]) expect(filesOf(dir), dir).toEqual(ALL)
  })

  it("reads the final status off the cell's lines: a pass still waiting on a line keeps its audio, one with stated differences does not", () => {
    const waiting = result("pass", "/b/waiting", { answered: [line("calls", "pass"), line("relay", "pending")] })
    const stated = result("pass", "/b/stated", { answered: [line("calls", "pass"), line("relay", "fail", true)] })
    const failing = result("pass", "/b/failing", { answered: [line("calls", "pass"), line("relay", "fail")] })
    expect(prunedOf("failing", [], [waiting, stated, failing])).toEqual(["/b/stated"])
  })

  it("leaves a file of another name and its directory where it removes the audio", async () => {
    const dir = bundle("other")
    fs.writeFileSync(path.join(dir, "media", "notes.txt"), "kept")
    await pruned("failing", [result("pass", dir)])
    expect(filesOf(dir)).toEqual(["media", "media.json", path.join("media", "notes.txt")])
  })

  it("follows no media directory that is a link", async () => {
    const elsewhere = path.join(bundle("elsewhere"), "media")
    const dir = path.join(root, "linked")
    fs.mkdirSync(dir)
    fs.symlinkSync(elsewhere, path.join(dir, "media"))
    await pruned("failing", [result("pass", dir)])
    expect(filesOf(elsewhere)).toEqual(["stream-0.wav", "stream-1.wav"])
    expect(fs.lstatSync(path.join(dir, "media")).isSymbolicLink()).toBe(true)
  })

  it("removes nothing under all, none, or no level, and a bundle with no audio is no fault", async () => {
    for (const level of ["all", "none", undefined] as const) {
      const dir = bundle(`kept-${level}`)
      await pruned(level, [result("pass", dir)])
      expect(filesOf(dir)).toHaveLength(4)
      expect(prunedOf(level, [], [result("pass", dir)])).toEqual([])
    }
    const bare = path.join(root, "bare")
    fs.mkdirSync(bare)
    await pruned("failing", [result("pass", bare)])
    expect(filesOf(bare)).toEqual([])
  })

  it("reads the three levels and no other", () => {
    expect(["none", "failing", "all", "some", ""].map(isLevel)).toEqual([true, true, true, false, false])
  })
})
