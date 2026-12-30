/**
 * A job stopped before its process could close its row: whoever reads the job
 * next finds it stopped, its row closed. The suite builds and drops its own
 * database.
 */
import { NodeServices } from "@effect/platform-node"
import * as Job from "@sip/corpus/jobs/job"
import { Jobs } from "@sip/store"
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { FUZZ_BINARIES, skipping } from "./base-route.ts"
import { onReference, opened, valued } from "./session-harness.ts"

const DATABASE = await scratch("session_job_stopped_test")

beforeAll(async () => {
  if (!served) return
  await fresh(DATABASE)
  await on(DATABASE, migrated)
  Object.assign(process.env, { DATABASE_URL: urlFor(DATABASE), CALLFUZZ_BIN_DIR: FUZZ_BINARIES })
})

afterAll(async () => {
  if (served) await drop(DATABASE)
})

const stored = <A, E>(effect: Effect.Effect<A, E, Jobs.Service | NodeServices.NodeServices>) => on(DATABASE, effect.pipe(Effect.provide(Jobs.layer), Effect.provide(NodeServices.layer)))

/** A job of the workspace whose process ends at the signal of a stop, stopped: its number, once the process is gone. */
const stoppedEarly = (sessions: string) =>
  Effect.gen(function*() {
    const jobs = yield* Jobs.Service
    const id = yield* jobs.create({ kind: "fuzz", lane: "reference", args: { lane: "reference" }, createdBy: "test", planned: 10 })
    yield* jobs.started(id, yield* Job.launch(sessions, id, ["sleep", "600"], sessions))
    const row = Effect.map(jobs.show(id), (shown) => shown!.job)
    yield* jobs.stop(id, 1)
    yield* Job.stop(yield* row)
    while (yield* Job.processAlive(yield* row)) yield* Effect.sleep("20 millis")
    expect((yield* row).status).toBe("running")
    return id
  })

describe.skipIf(!served || skipping)("a job stopped before it could close its row", () => {
  it("reads as stopped, and its row is closed", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const job = yield* Effect.promise(() => stored(stoppedEarly(path.join(place.workspace, "runs"))))
        expect(yield* valued(place, id, "", `(yield* job(${job})).state`)).toBe("stopped")
        const closed = yield* Effect.promise(() => stored(Effect.flatMap(Jobs.Service, (jobs) => jobs.show(job))))
        expect([closed?.job.status, closed?.job.finishedAt === null]).toEqual(["interrupted", false])
      })))
})
