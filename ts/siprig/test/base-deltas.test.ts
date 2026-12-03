/**
 * The base's classification of a campaign's lanes: a lane naming a list of the
 * pack's ready classifier classifies its cells by it, a list beside the lane's
 * own file standing in, each naming the file that decides; a lane naming none
 * classifies nothing; a lane naming a
 * list the pack has no lists for, a list naming an id no generic row has, and
 * a list that is not there refuse the run.
 */
import { NodeFileSystem } from "@effect/platform-node"
import type { Deltas } from "@sip/campaign-runner/deltas"
import * as Effect from "effect/Effect"
import * as Result from "effect/Result"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { deltasOf, type LaneList } from "../src/base-deltas.ts"

type CaseContext = Parameters<Deltas["classifierFor"]>[0]
type Probe = Parameters<ReturnType<Deltas["classifierFor"]>>[0]

const made: Array<string> = []

afterEach(() => {
  for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true })
})

const ROW = "bye-teardown-cross-answered-locally"

/** A directory holding `files`, each a JSON lane list. */
const dirOf = (files: Readonly<Record<string, unknown>>): string => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "base-deltas-"))
  made.push(dir)
  for (const [name, body] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), JSON.stringify(body))
  return dir
}

const listOf = (lane: string, ...rules: ReadonlyArray<string>) => ({ lane, accepted: rules.map((rule) => ({ rule })), known_bug: [] })

const run = (lists: string | undefined, lanes: ReadonlyArray<LaneList>) =>
  Effect.runPromise(Effect.result(deltasOf(lists, lanes)).pipe(Effect.provide(NodeFileSystem.layer)))

/** A cell where no teardown crossed: the system's BYE, answered. */
const CONTEXT: CaseContext = {
  pack: undefined,
  document: { unackedFinals: [], calls: 1, attempts: [], steps: [] },
  run: {
    messages: 0,
    legs: 0,
    legsTornDownBySystem: 0,
    sentRSeqs: new Map(),
    openers: new Map(),
    receptions: new Map(),
    sent: new Map(),
    byeAheadOfInviteFinal: new Set()
  }
}

const trying: Probe = {
  kind: "shape",
  step: "s13",
  shapeKind: { shape: "trying-omitted", final: 487, afterMs: 2 },
  scope: { kind: "response", status: 100, cseqMethod: "INVITE" }
}

describe("the base's classification of a campaign's lanes", () => {
  it("classifies a lane's cells by the list it names, and nothing on a lane naming none", async () => {
    const lists = dirOf({ "sbc.json": listOf("sbc", ROW, "trying-omitted-before-final") })
    const lanesDir = dirOf({})
    const read = await run(lists, [
      { lane: "sbc", file: path.join(lanesDir, "sbc.toml"), list: "sbc" },
      { lane: "simulated", file: path.join(lanesDir, "simulated.toml"), list: undefined }
    ])
    expect(Result.isSuccess(read) && [...read.success.keys()]).toEqual(["sbc"])
    const deltas = Result.isSuccess(read) ? read.success.get("sbc") : undefined
    expect(deltas?.classifierFor(CONTEXT)(trying)).toEqual({ class: "accepted", rule: "trying-omitted-before-final", ticket: "" })
    expect(deltas?.whyOf(ROW)).toMatch(/RFC 3261 §15\.1\.2/)
    expect(deltas?.list).toEqual({ file: path.join(lists, "sbc.json"), pack: true })
  })

  it("reads a list beside the lane's own file in place of the pack's", async () => {
    const lists = dirOf({ "sbc.json": listOf("sbc", "trying-omitted-before-final") })
    const lanesDir = dirOf({ "sbc.deltas.json": listOf("sbc", ROW) })
    const read = await run(lists, [{ lane: "sbc", file: path.join(lanesDir, "sbc.toml"), list: "sbc" }])
    const deltas = Result.isSuccess(read) ? read.success.get("sbc") : undefined
    expect(deltas?.classifierFor(CONTEXT)(trying)).toEqual({ class: "unlisted", rule: "trying-omitted-before-final", ticket: "" })
    expect(deltas?.list).toEqual({ file: path.join(lanesDir, "sbc.deltas.json"), pack: false })
  })

  it("refuses a lane naming a list where the pack names none, an id no generic row has, and a list that is not there", async () => {
    const lanesDir = dirOf({})
    const file = path.join(lanesDir, "sbc.toml")
    const refusal = async (lists: string | undefined, list: string) => {
      const read = await run(lists, [{ lane: "sbc", file, list }])
      return Result.isFailure(read) ? read.failure : "loaded"
    }
    expect(await refusal(undefined, "sbc")).toBe(`${file}: differences.delta_list names the list sbc, and the pack names no [deltas] lists`)
    const lists = dirOf({ "sbc.json": listOf("sbc", "a-row-of-its-own") })
    expect(await refusal(lists, "sbc")).toBe(
      `${file}: differences.delta_list: ${path.join(lists, "sbc.json")}: lane sbc lists rule a-row-of-its-own, which the registry does not define`
    )
    expect(await refusal(lists, "none")).toBe(`${file}: differences.delta_list: ${path.join(lists, "none.json")}: no such list`)
  })
})
