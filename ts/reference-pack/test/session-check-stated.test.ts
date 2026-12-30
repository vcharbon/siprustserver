/**
 * What says that a case's check in code ran: a result names the lines that
 * were checked, and prints that the check passed; a module whose `checks` is
 * no plain record is refused; and the help sends a file of cases to `load`,
 * for an `import` brings no check. The suite builds and drops its own
 * database (`@sip/store/test-server`). `TOOLCHAIN_TEST_SKIP=1` skips it.
 */
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { skipping } from "./base-route.ts"
import { asked, onReference, opened, valued } from "./session-harness.ts"

const DATABASE = await scratch("session_check_stated_test")

beforeAll(async () => {
  if (!served) return
  await fresh(DATABASE)
  await on(DATABASE, migrated)
  process.env["DATABASE_URL"] = urlFor(DATABASE)
})

afterAll(async () => {
  if (served) await drop(DATABASE)
})

const CASES = `import { answered } from "./cases.ts"
const document = (id: string) => ({ ...answered.document, case: { ...answered.document.case, id, title: id } })
const named = (id: string) => ({ ...answered, id, case: id, document: document(id), claims: { "call-records": { count: 1 } } })
export default [named("looked"), named("plain")]
`

const SHOWN = `import { inspect } from "node:util"\n`

describe.skipIf(!served || skipping)("a result whose case states a check in code", () => {
  it("names the check among the lines checked, and prints that it passed, in a run and in a campaign", () =>
    onReference((place) =>
      Effect.gen(function*() {
        fs.writeFileSync(path.join(place.workspace, "looked.ts"), `${CASES}export const checks = { looked: () => [] }\n`)
        const { id } = yield* opened(place)
        const printed = ["simulated: 2 passed, 0 failed", "  pass looked: case-check passed", "  pass plain"]
        const checked = (ran: string) => `${ran}.results.map(({ checked }) => ["call", "rfc-audit", "case-check"].map((line) => checked.includes(line)))`
        const right = [[true, true, true], [true, true, false]]
        expect(yield* valued(place, id, `${SHOWN}const ran = yield* run(yield* load("looked.ts"), { lane: "simulated" })`, `inspect(ran).split("\\n")`)).toEqual(printed)
        expect(yield* valued(place, id, "", checked("ran"))).toEqual(right)

        const started = yield* asked(place, id, `yield* campaign.start(["looked.ts"], { lanes: ["simulated"] })`)
        const job = started._tag === "Job" ? started.id : expect.fail(JSON.stringify(started))
        expect(yield* valued(place, id, `const [stored] = yield* (yield* (yield* job(${job})).ended()).result()`, `inspect(stored).split("\\n")`)).toEqual(printed)
        expect(yield* valued(place, id, "", checked("stored!"))).toEqual(right)
      })))

  it("comes from a file read by `load`, as the general help says", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        expect(yield* asked(place, id, "print(help())")).toMatchObject({ _tag: "Done", printed: expect.stringMatching(/^ {2}load: .*`import`.*check/m) })
      })))

  it("is refused with its file where the `checks` of the file is no plain record", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        for (const checks of [`new Map([["looked", () => ["wrong"]]])`, "[]"]) {
          fs.writeFileSync(path.join(place.workspace, "looked.ts"), `${CASES}export const checks = ${checks}\n`)
          expect(yield* asked(place, id, `yield* load("looked.ts")`), checks).toMatchObject({
            _tag: "Failed",
            error: { tag: "CaseBroken", message: expect.stringMatching(/looked\.ts.*`checks`.*record/) }
          })
        }
      })))
})
