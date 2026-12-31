/**
 * A lane stopped while a session places a failed drawn call on it again: the
 * session is known to hold the lane, and one stop ends the calls placed again
 * and the run that waits behind them. The suite builds and drops its own
 * database.
 */
import { SessionClient } from "@sip/session"
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { FUZZ_BINARIES, skipping } from "./base-route.ts"
import { asked, CASES, onReference, opened, valued } from "./session-harness.ts"

const DATABASE = await scratch("session_stop_test")

/** The bound of the runner that fails a call of more messages. */
const BOUND = "B2BUA_MAX_MESSAGES_PER_CALL"

beforeAll(async () => {
  if (!served) return
  await fresh(DATABASE)
  await on(DATABASE, migrated)
  Object.assign(process.env, { DATABASE_URL: urlFor(DATABASE), CALLFUZZ_BIN_DIR: FUZZ_BINARIES, [BOUND]: "5" })
})

afterAll(async () => {
  delete process.env[BOUND]
  if (served) await drop(DATABASE)
})

describe.skipIf(!served || skipping)("a lane that a session places a call on again", () => {
  it("is held by the session, and one stop ends the calls placed and the run behind them", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const lanes = Effect.map(SessionClient.running(place.root), (running) => running.find((one) => one.id === id)?.lanes)
        yield* asked(place, id, `const fuzzing = yield* fuzz({ lane: "reference", cells: "end=caller-bye,talk=short", calls: 4, seed: 1 })`)
        yield* asked(place, id, "const [worst] = yield* (yield* (yield* job(fuzzing.id)).ended()).failures()")
        expect(yield* lanes).toEqual([])

        const reducing = yield* asked(place, id, "yield* worst!.minimise({ times: 20 })", 0)
        const call = reducing._tag === "Running" ? reducing.id : ""
        while ((yield* valued(place, id, "", `calls().find((one) => one.id === "${call}")?.progress ?? ""`)) === "") yield* Effect.sleep("20 millis")
        expect(yield* lanes).toEqual(["reference"])

        const queued = yield* asked(place, id, `${CASES}yield* run(busy, { lane: "reference" })`, 2)
        expect(queued).toMatchObject({ _tag: "Running", progress: expect.stringContaining("waits for") })
        const { said } = yield* SessionClient.stop(place.root, id, "lane:reference")
        expect(said).toContain("1 run(s) on it stopped")
        expect(said).toContain("the calls placed again on reference are stopped")
        expect(yield* valued(place, id, "", `(yield* lanes()).find((one) => one.id === "reference")!.state`)).toBe("free")
        expect(yield* lanes).toEqual([])
      })))
})
