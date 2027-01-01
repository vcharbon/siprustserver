/**
 * A campaign started while another run's system writes the lane's packet
 * capture: a fuzz job's calls, or a lane a session keeps idle. The campaign
 * waits for the lane, its failed cell gets the packets of its calls, and the
 * lane takes the next run. The suite builds and drops its own database.
 */
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { blocksOf } from "../collectors/capture/cut.ts"
import { FUZZ_BINARIES, skipping } from "./base-route.ts"
import { asked, CASES, onReference, opened, type Place, standing, until, valued } from "./session-harness.ts"

const DATABASE = await scratch("session_capture_test")

beforeAll(async () => {
  if (!served) return
  await fresh(DATABASE)
  await on(DATABASE, migrated)
  Object.assign(process.env, { DATABASE_URL: urlFor(DATABASE), CALLFUZZ_BIN_DIR: FUZZ_BINARIES })
})

afterAll(async () => {
  if (served) await drop(DATABASE)
})

/** Starts a campaign of a passing and of a failing case from session `id`, `meanwhile` run once it started: each case's status and how many packets its `capture` attachment holds, then the status of a run of the session on the same lane. */
const campaignThenRun = <E = never, R = never>(place: Place, id: string, meanwhile: Effect.Effect<void, E, R> = Effect.void as Effect.Effect<void, E, R>) =>
  Effect.gen(function*() {
    fs.writeFileSync(path.join(place.workspace, "campaign.ts"), `import { busy, wrong } from "./cases.ts"\nexport default [busy, wrong].map((one) => ({ ...one, case: one.id, claims: { "call-records": { count: 1 } } }))\n`)
    yield* asked(place, id, `const started = yield* campaign.start(["campaign.ts"], { lanes: ["reference"] })`)
    yield* meanwhile
    const cells: ReadonlyArray<readonly [string, string, string]> = yield* valued(
      place,
      id,
      "const [ran] = yield* (yield* (yield* job(started.id)).ended()).result()",
      "ran!.results.map((one) => [one.case, one.status, one.bundle])"
    )
    const after = yield* valued(place, id, `${CASES}const next = yield* run(busy, { lane: "reference" })`, "[next.passed, next.failed]")
    return { cells: cells.map(([name, status, bundle]) => [name, status, packetsIn(bundle)]), after }
  })

/** How many packets the `capture` collector attached to the cell of `bundle`; none where it attached nothing. */
const packetsIn = (bundle: string): number | undefined => {
  const lines = path.join(bundle, "attachments.jsonl")
  if (!fs.existsSync(lines)) return undefined
  const rows: ReadonlyArray<{ readonly source: string; readonly kind: string; readonly file: string }> = fs.readFileSync(lines, "utf8").split("\n").filter((line) => line !== "").map((line) => JSON.parse(line))
  const cut = rows.find((row) => row.source === "capture" && row.kind === "file")
  return cut === undefined ? undefined : blocksOf(fs.readFileSync(path.join(bundle, cut.file))).filter((block) => block.type === 6).length
}

/** The passing case with no capture of its own, the failing one with its packets, and a run after them that passes. */
const RIGHT = { cells: [["busy", "pass", undefined], ["wrong", "failure", expect.any(Number)]], after: [1, 0] }

describe.skipIf(!served || skipping)("a campaign over a lane whose system captures", () => {
  it("runs once the calls of a fuzz job ended", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        yield* asked(place, id, `const fuzzing = yield* fuzz({ lane: "reference", cells: "end=caller-bye,talk=short", calls: 40, cps: 10, seed: 3 })`)
        yield* until(() => fs.existsSync(place.capture) && fs.statSync(place.capture).size > 20_000)
        const drawn = Effect.gen(function*() {
          expect(yield* valued(place, id, "const drawn = yield* (yield* job(fuzzing.id)).ended()", "[drawn.state, drawn.over]")).toEqual(["done", 40])
        })
        expect(yield* campaignThenRun(place, id, drawn)).toEqual(RIGHT)
      })))

  it("runs on the lane a session kept idle", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        yield* valued(place, id, `${CASES}yield* run(busy, { lane: "reference" })`, "0")
        expect(standing(place)).toHaveLength(1)
        expect(yield* campaignThenRun(place, id)).toEqual(RIGHT)
      })))
})
