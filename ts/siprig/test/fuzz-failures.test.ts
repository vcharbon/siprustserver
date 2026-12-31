/**
 * What a session reads of a failed drawn call placed again or reduced: the
 * calls that failed as it did apart from those that failed in another way,
 * and which form of a case holds what it needs to fail.
 */
import { NodeServices } from "@effect/platform-node"
import * as Effect from "effect/Effect"
import type * as FileSystem from "effect/FileSystem"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import { inspect } from "node:util"
import { FuzzFailures } from "../src/fuzz-failures.ts"

const root = fs.mkdtempSync(path.join(os.tmpdir(), "fuzz-failures-"))
afterAll(() => fs.rmSync(root, { recursive: true, force: true }))

/** The directory `name` of a judged run of `placed` calls, `failed` naming each failing call and the signature it shows. */
const judged = (name: string, placed: number, failed: ReadonlyArray<readonly [call: string, sig: string]>): string => {
  const dir = path.join(root, name)
  fs.mkdirSync(dir)
  const sigs = [...new Set(failed.map(([, sig]) => sig))]
  const signatures = sigs.map((sig) => ({ sig, check: "outcome", clause: "ending", rule: `status_${sig}`, step: null, calls: 1 }))
  fs.writeFileSync(path.join(dir, "verdict.json"), JSON.stringify({ placed, failed: 1, error: null, signatures }))
  fs.writeFileSync(path.join(dir, "findings.jsonl"), failed.map(([call_id, sig]) => `${JSON.stringify({ sig, seed: "0x7", call_id })}\n`).join(""))
  return dir
}

const provided = <A, E>(effect: Effect.Effect<A, E, FileSystem.FileSystem>) => Effect.provide(effect, NodeServices.layer)

/** The failure 503 of a run, whose calls placed again say `said`. */
const failureSaying = (name: string, said: string) =>
  Effect.gen(function*() {
    const dir = judged(name, 10, [["a", "503"]])
    const answer = Effect.succeed({ code: 0, said })
    const [failure] = FuzzFailures.failuresOf(yield* provided(FuzzFailures.judgedIn(dir)), dir, { read: () => answer, placed: () => answer }, provided)
    return failure!
  })

describe("a failed call placed again", () => {
  it("counts the calls that failed as it did, and gives the others apart", () =>
    Effect.runPromise(Effect.gen(function*() {
      const again = judged("again", 4, [["1", "481"], ["2", "481"], ["3", "503"]])
      const replay = yield* (yield* failureSaying("first", `read ${again}/TRIAGE.md\n`)).replay({ times: 4 })
      expect([replay.calls, replay.failed, replay.others.map(({ count, line }) => [count, line])]).toEqual([4, 1, [[2, "outcome ending status_481"]]])
      expect(inspect(replay)).toMatch(/^1 of 4 failed as it did\n.*2 calls.*status_481/)
    })))

  it("failed in no call where another defect stands in its place", () =>
    Effect.runPromise(Effect.gen(function*() {
      const again = judged("other", 3, [["1", "481"], ["2", "481"], ["3", "481"]])
      const replay = yield* (yield* failureSaying("gone", `read ${again}/TRIAGE.md\n`)).replay({ times: 3 })
      expect([replay.failed, replay.others.length]).toEqual([0, 1])
    })))
})

describe("a failed call reduced", () => {
  it.each([
    ["nothing it drew: the plainest call fails so", "defineBasicCase"],
    ["nothing it drew: a plain call held 3.2 s fails so", "defineBasicCase"],
    ["nothing it drew: a plain call that rang 5.1 s fails so", "defineBasicCase"],
    ["nothing it drew: a plain call held 3.2 s fails so, and so does a plain call of 14 messages", "defineBasicCase"],
    ["nothing it drew: a plain call of 14 messages fails so", "CallFlow"],
    ["cancel+2796ms (no CANCEL was sent)", "CallFlow"],
    ["end=callee-bye", "defineBasicCase"],
    ["end=callee-bye (no BYE was sent)", "defineBasicCase"],
    ["end=cancel-after-final (no CANCEL was sent)", "CallFlow"],
    ["win=later-fork, 1xx=reliable", "CallFlow"],
    ["hdr:emoji, end=callee-bye", "CallFlow"],
    ["drop-rate=0.03, 1xx=reliable", "none"],
    ["lost-message:bye", "none"],
    ["decor(bob):cseq-tab, 1xx=reliable", "none"],
    ["held(bob): rings late200=no (not reduced)", "none"]
  ])("says which form of a case holds %s", (needs, form) =>
    Effect.runPromise(Effect.gen(function*() {
      const cause = yield* (yield* failureSaying(`needs ${needs.replaceAll("/", " ")}`, `  1. 3 of 3 as drawn\nneeds: ${needs}\n`)).minimise()
      expect([cause.needs, cause.form]).toEqual([needs, form])
      expect(inspect(cause)).toContain(form === "none" ? "No case holds it" : `\`${form}\` holds it`)
    })))

  it("says that it did not fail again, and needs nothing known", () =>
    Effect.runPromise(Effect.gen(function*() {
      const cause = yield* (yield* failureSaying("sound", "  1. 0 of 3 as drawn\nnot reduced: the call did not fail so again\n")).minimise()
      expect([cause.needs, cause.form]).toEqual([undefined, undefined])
      expect(inspect(cause)).toContain("did not fail so again")
    })))
})
