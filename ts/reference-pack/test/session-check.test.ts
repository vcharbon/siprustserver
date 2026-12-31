/**
 * A case's check in code (ADR-0092 item 13): a line of its own beside the
 * others of its case, the same by a session's `run` and by a campaign given as
 * files, on the simulated lane and on the reference one. A module whose checks
 * do not hold is refused when it is loaded. The suite builds and drops its own
 * database (`@sip/store/test-server`). `TOOLCHAIN_TEST_SKIP=1` skips it.
 */
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { skipping } from "./base-route.ts"
import { asked, onReference, opened, type Place, valued } from "./session-harness.ts"

const DATABASE = await scratch("session_check_test")

beforeAll(async () => {
  if (!served) return
  await fresh(DATABASE)
  await on(DATABASE, migrated)
  process.env["DATABASE_URL"] = urlFor(DATABASE)
})

afterAll(async () => {
  if (served) await drop(DATABASE)
})

const LANES = ["simulated", "reference"]

/** Puts the cases with their checks in the workspace of `place`, their file as `edit` gives it. */
const written = ({ workspace }: Place, edit: (text: string) => string = (text) => text): void => {
  for (const [from, to] of [["session-cases.ts", "session-cases.ts"], ["check-cases.ts", "checked.ts"]] as const) {
    fs.writeFileSync(path.join(workspace, to), edit(fs.readFileSync(path.join(import.meta.dirname, "fixtures", from), "utf8")))
  }
}

/** What each case comes to on any lane, by a run or by a campaign: its status, and the reasons it did not pass. */
const COME_TO = [
  ["faulty", "failure", [
    { check: "case-check", seen: "the caller hears no ring" },
    { check: "case-check", seen: "the called party is dialled twice" }
  ]],
  ["plain", "pass", []],
  ["promised", "failure", [{ check: "case-check", seen: expect.stringMatching(/a promise.*not a list of strings/) }]],
  ["sound", "pass", []],
  ["thrown", "failure", [{ check: "case-check", seen: "the check threw Error: no third leg" }]],
  ["wrong", "failure", [{ check: "A final status", expected: "404", seen: "486" }]]
]

const READ = "results.map((one) => [one.case, one.status, one.failures])"

describe.skipIf(!served || skipping)("a case's check in code", () => {
  it("answers a line of its own in a run", () =>
    onReference((place) =>
      Effect.gen(function*() {
        written(place)
        const { id } = yield* opened(place)
        for (const lane of LANES) {
          expect(yield* valued(place, id, `const ran = yield* run(yield* load("checked.ts"), { lane: "${lane}" })`, `ran.${READ}`), lane).toEqual(COME_TO)
        }
      })))

  it("answers the same line in a campaign given as files, stored for a case that has a check alone", () =>
    onReference((place) =>
      Effect.gen(function*() {
        written(place)
        const { id } = yield* opened(place)
        const started = yield* asked(place, id, `yield* campaign.start(["checked.ts"], { lanes: ${JSON.stringify(LANES)} })`)
        const job = started._tag === "Job" ? started.id : expect.fail(JSON.stringify(started))
        const read = yield* valued(place, id, `const ran = yield* (yield* (yield* job(${job})).ended()).result()`, `ran.map((lane) => [lane.lane, lane.${READ}])`)
        expect(read).toEqual(LANES.map((lane) => [lane, COME_TO]))

        const lines = yield* Effect.promise(() =>
          on(DATABASE, Effect.flatMap(SqlClient, (sql) => sql<{ readonly case: string; readonly answer: string }>`
            SELECT DISTINCT case_id AS "case", answer FROM verifications WHERE name = 'case-check' ORDER BY case_id`)))
        expect(lines.map((line) => [line.case.replace(/ \[.*\]$/, ""), line.answer])).toEqual([
          ["faulty", "fail"],
          ["promised", "fail"],
          ["sound", "pass"],
          ["thrown", "fail"],
          ["wrong", "pass"]
        ])
      })))

  it("is the one its file states when the file is loaded again", () =>
    onReference((place) =>
      Effect.gen(function*() {
        written(place)
        const { id } = yield* opened(place)
        const SOUND = `const sound = (yield* load("checked.ts")).filter((one) => one.case === "sound")\nconst one = yield* run(sound, { lane: "simulated" })`
        expect(yield* valued(place, id, SOUND, "one.results[0]?.status")).toBe("pass")
        written(place, (text) => text.replace(`includes("alice@`, `includes("carol@`))
        expect(yield* valued(place, id, SOUND, "one.results[0]?.failures")).toEqual([{ check: "case-check", seen: "the called party does not see who calls" }])
      })))

  it("refuses its file where it names no case of it, or a field no call has, before a call is placed", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const refusal = (edit: (text: string) => string) => {
          written(place, edit)
          return asked(place, id, `yield* load("checked.ts")`)
        }
        expect(yield* refusal((text) => text.replace("  faulty: ()", "  fautly: ()"))).toMatchObject({
          _tag: "Failed",
          error: { tag: "CaseBroken", message: expect.stringMatching(/fautly.*faulty, plain, promised, sound, thrown, wrong/) }
        })
        expect(yield* refusal((text) => text.replace("call.messages.find", "call.mesages.find"))).toMatchObject({
          _tag: "Failed",
          error: { tag: "CaseBroken", message: expect.stringMatching(/checked\.ts:\d+:\d+.*mesages/) }
        })
      })))
})
