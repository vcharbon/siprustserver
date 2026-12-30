/**
 * A lane that a session keeps standing between two runs, met by whoever takes
 * one of its addresses: its own session leaves it, a session that died has
 * what it left ended. What a live session does is tested with its runs (the
 * reference pack's `session-lanes.test.ts`).
 */
import { NodeServices } from "@effect/platform-node"
import * as Effect from "effect/Effect"
import * as Exit from "effect/Exit"
import * as Layer from "effect/Layer"
import * as Scope from "effect/Scope"
import { type ChildProcess, spawn } from "node:child_process"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, expect, it } from "vitest"
import { Roots } from "../src/deployment/index.js"
import * as StandingLanes from "../src/standing-lanes.js"

const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), "standing-lanes-test-"))
afterAll(() => fs.rmSync(ROOT, { recursive: true, force: true }))

const services = Layer.merge(
  NodeServices.layer,
  Roots.layerWith({
    paths: () => Effect.die("unused"),
    pcapRoots: Effect.succeed([]),
    locks: Effect.succeed(path.join(ROOT, "locks")),
    bench: Effect.die("unused")
  })
)

/** Resolves once `child` ended. */
const ended = (child: ChildProcess) =>
  Effect.promise(() => new Promise<void>((resolve) => child.signalCode === null ? child.once("exit", () => resolve()) : resolve()))

/** A process that runs until it is ended. */
const process = Effect.acquireRelease(
  Effect.sync(() => spawn("sleep", ["987"], { stdio: "ignore" })),
  (child) => Effect.sync(() => void child.kill("SIGKILL"))
)

const OWNER = { session: "s-dead", root: path.join(ROOT, "sessions"), lane: "left", locks: ["127.0.0.1:5160"] }

it("is ended where its session died, once one of its addresses is taken, and not before", () =>
  Effect.gen(function*() {
    const [batch, system] = [yield* process, yield* process]
    const stated = yield* Scope.make()
    yield* StandingLanes.recorded(OWNER, [batch.pid!, system.pid!]).pipe(Scope.provide(stated))
    batch.kill("SIGTERM")

    yield* StandingLanes.givenBack(["127.0.0.1:5161"], "a run", undefined, undefined)
    yield* StandingLanes.givenBack(OWNER.locks, "a run", OWNER, undefined)
    expect((yield* StandingLanes.on(OWNER.locks)).map(({ session }) => session)).toEqual(["s-dead"])
    expect(system.signalCode).toBeNull()

    const waits: Array<string | undefined> = []
    yield* StandingLanes.givenBack(OWNER.locks, "a run", undefined, (whom) => Effect.sync(() => void waits.push(whom)))
    expect(waits).toEqual(["session s-dead to give back the lane left", undefined])
    yield* ended(system)
    expect(system.signalCode).toBe("SIGTERM")
    expect(yield* StandingLanes.on(OWNER.locks)).toEqual([])
    yield* Scope.close(stated, Exit.void)
  }).pipe(Effect.scoped, Effect.provide(services), Effect.runPromise))
