/**
 * What a session tells of a case's check in code: its example, run as it is
 * printed, then kept in a file as its last lines say and run by a campaign;
 * and the call a check reads, printed with the functions that take one.
 */
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { skipping } from "./base-route.ts"
import { asked, onReference, opened, type Place, valued } from "./session-harness.ts"

const DATABASE = await scratch("session_check_example_test")

beforeAll(async () => {
  if (!served) return
  await fresh(DATABASE)
  await on(DATABASE, migrated)
  process.env["DATABASE_URL"] = urlFor(DATABASE)
})

afterAll(async () => {
  if (served) await drop(DATABASE)
})

/** What the expression `code` prints in session `id`. */
const printed = (place: Place, id: string, code: string) =>
  Effect.flatMap(asked(place, id, `print(${code})`), (answer) =>
    answer._tag === "Done" ? Effect.succeed(answer.printed) : Effect.die(new Error(JSON.stringify(answer))))

describe.skipIf(!served || skipping)("the example of a check in code", () => {
  it("passes as it is printed, and in the file its last lines describe", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const example = yield* printed(place, id, `examples("check")`)
        expect(yield* asked(place, id, example), example).toMatchObject({ _tag: "Done" })
        expect(yield* valued(place, id, "", "[timed.passed, timed.failed]")).toEqual([1, 0])

        const stated = example.slice(example.indexOf("import "), example.indexOf("const timed"))
        const kept = example.split("\n").filter((line) => line.startsWith("//   ")).map((line) => line.slice(5))
        fs.writeFileSync(
          path.join(place.workspace, "ringing.ts"),
          [stated, ...kept].join("\n")
        )
        expect(yield* valued(place, id, `const read = yield* load("ringing.ts")`, "read.map(({ check }) => typeof check)")).toEqual(["function"])
        const answer = yield* asked(place, id, `yield* campaign.start(["ringing.ts"], { lanes: ["simulated"] })`)
        const job = answer._tag === "Job" ? answer.id : expect.fail(JSON.stringify(answer))
        expect(yield* valued(place, id, `const ran = yield* (yield* (yield* job(${job})).ended()).result()`, "ran.map(({ passed, failed }) => [passed, failed])")).toEqual([[1, 0]])
      })))

  it("is found from `help(run)`, which prints the call a check reads", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const help = yield* printed(place, id, "help(run)")
        for (const told of [`examples("check")`, "interface CallView", "interface Message", "interface Heard", "interface ListenerAudio"]) expect(help).toContain(told)
        expect(yield* printed(place, id, "help(load)")).toContain("`checks: Checks`")
      })))

  it("is refused by a campaign of files before a job starts, where its types do not hold", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        fs.writeFileSync(path.join(place.workspace, "typo.ts"), `import { answered } from "./cases.ts"
import type { Checks } from "@sip/basic-case"
export default [answered]
export const checks: Checks = { answered: (call) => call.mesages.map(({ raw }) => raw) }
`)
        expect(yield* asked(place, id, `yield* campaign.start(["typo.ts"], { lanes: ["simulated"] })`)).toMatchObject({
          _tag: "Failed",
          error: { tag: "JobRefused", message: expect.stringMatching(/typo\.ts:4:\d+.*mesages/) }
        })
      })))
})
