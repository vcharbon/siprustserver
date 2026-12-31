/**
 * A check in code that answers what no line can hold as it is: its case fails
 * on its own line, and every other case of the run or of the campaign keeps
 * its result. The suite builds and drops its own database
 * (`@sip/store/test-server`). `TOOLCHAIN_TEST_SKIP=1` skips it.
 */
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { skipping } from "./base-route.ts"
import { asked, onReference, opened, type Place, valued } from "./session-harness.ts"

const DATABASE = await scratch("session_check_odd_test")

beforeAll(async () => {
  if (!served) return
  await fresh(DATABASE)
  await on(DATABASE, migrated)
  process.env["DATABASE_URL"] = urlFor(DATABASE)
})

afterAll(async () => {
  if (served) await drop(DATABASE)
})

const COME_TO = [
  ["bare", "failure", [{ check: "case-check", seen: expect.stringMatching(/^the check threw .*null prototype/) }]],
  ["bytes", "failure", [{ check: "case-check", seen: "the body is a\\u0000b\nand \ufffd alone" }]],
  ["fine", "pass", []],
  ["gaps", "failure", [{ check: "case-check", seen: "the check answered a list with undefined in it, not a list of strings" }]]
]

const READ = "results.map((one) => [one.case, one.status, one.failures])"

const written = ({ workspace }: Place) =>
  fs.copyFileSync(path.join(import.meta.dirname, "fixtures", "odd-answers.ts"), path.join(workspace, "odd.ts"))

describe.skipIf(!served || skipping)("a check in code whose answer no line can hold", () => {
  it("fails its own case alone in a run", () =>
    onReference((place) =>
      Effect.gen(function*() {
        written(place)
        const { id } = yield* opened(place)
        expect(yield* valued(place, id, `const ran = yield* run(yield* load("odd.ts"), { lane: "simulated" })`, `ran.${READ}`)).toEqual(COME_TO)
      })))

  it("fails its own case alone in a campaign, whose report is stored", () =>
    onReference((place) =>
      Effect.gen(function*() {
        written(place)
        const { id } = yield* opened(place)
        const started = yield* asked(place, id, `yield* campaign.start(["odd.ts"], { lanes: ["simulated"] })`)
        const job = started._tag === "Job" ? started.id : expect.fail(JSON.stringify(started))
        expect(yield* valued(place, id, `const [ran] = yield* (yield* (yield* job(${job})).ended()).result()`, `ran!.${READ}`)).toEqual(COME_TO)
      })))
})
