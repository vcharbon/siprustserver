/**
 * The collectors that run on a failure, where only its check in code fails a
 * case: the lane's packet capture is cut for it as for any failed one. The
 * suite builds and drops its own database (`@sip/store/test-server`).
 * `TOOLCHAIN_TEST_SKIP=1` skips it.
 */
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterAll, beforeAll, expect, it } from "vitest"
import { skipping } from "./base-route.ts"
import { asked, onReference, opened, valued } from "./session-harness.ts"

const DATABASE = await scratch("session_check_capture_test")

beforeAll(async () => {
  if (!served) return
  await fresh(DATABASE)
  await on(DATABASE, migrated)
  process.env["DATABASE_URL"] = urlFor(DATABASE)
})

afterAll(async () => {
  if (served) await drop(DATABASE)
})

const FILE = `import { answered } from "./cases.ts"
import type { Checks } from "@sip/basic-case"
const document = (id: string) => ({ ...answered.document, case: { ...answered.document.case, id, title: id } })
const named = (id: string) => ({ ...answered, id, case: id, document: document(id), claims: { "call-records": { count: 1 } } })
export default [named("faulty"), named("sound")]
export const checks: Checks = { faulty: () => ["the ring comes late"], sound: () => [] }
`

/** Whether the lane's packet capture was cut for the cell of `bundle`. */
const isCaptured = (bundle: string): boolean => {
  const lines = path.join(bundle, "attachments.jsonl")
  return fs.existsSync(lines) && fs.readFileSync(lines, "utf8").includes(`"capture"`)
}

it.skipIf(!served || skipping)("keeps the packets of a case that only its check failed", () =>
  onReference((place) =>
    Effect.gen(function*() {
      fs.writeFileSync(path.join(place.workspace, "judged.ts"), FILE)
      const { id } = yield* opened(place)
      const started = yield* asked(place, id, `yield* campaign.start(["judged.ts"], { lanes: ["reference"] })`)
      const job = started._tag === "Job" ? started.id : expect.fail(JSON.stringify(started))
      const cells: ReadonlyArray<readonly [string, string, string]> = yield* valued(
        place,
        id,
        `const [ran] = yield* (yield* (yield* job(${job})).ended()).result()`,
        "ran!.results.map((one) => [one.case, one.status, one.bundle])"
      )
      expect(cells.map(([name, status, bundle]) => [name, status, isCaptured(bundle)])).toEqual([["faulty", "failure", true], ["sound", "pass", false]])
    })))
