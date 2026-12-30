/**
 * A lane that a session keeps standing between two runs, met by whoever takes
 * a lane or asks which stand: its own session leaves it, a session that died
 * has what it left ended, whatever the lane. What a live session does is tested with its runs (the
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

/** What stands by its records. */
const recorded = () => fs.readdirSync(path.join(ROOT, "locks", "standing"))

/** Runs `met` on the lane of a session that died, whose batch process ended with it: its system ends and its record goes. */
const leftBehind = <A, E>(met: (system: ChildProcess) => Effect.Effect<A, E, Layer.Success<typeof services>>) =>
  Effect.gen(function*() {
    const [batch, system] = [yield* process, yield* process]
    const stated = yield* Scope.make()
    yield* StandingLanes.recorded(OWNER, [batch.pid!, system.pid!]).pipe(Scope.provide(stated))
    batch.kill("SIGTERM")
    yield* met(system)
    yield* ended(system)
    expect(system.signalCode).toBe("SIGTERM")
    expect(recorded()).toEqual([])
    yield* Scope.close(stated, Exit.void)
  }).pipe(Effect.scoped, Effect.provide(services), Effect.runPromise)

it("is ended where its session died, once any lane is taken, but by its own session", () =>
  leftBehind((system) =>
    Effect.gen(function*() {
      yield* StandingLanes.givenBack(OWNER.locks, "a run", OWNER, undefined)
      expect(recorded()).toHaveLength(1)
      expect(system.signalCode).toBeNull()

      const waits: Array<string | undefined> = []
      yield* StandingLanes.givenBack(["127.0.0.1:5161"], "a run", undefined, (whom) => Effect.sync(() => void waits.push(whom)))
      expect(waits).toEqual(["the end of what a dead session left: the lane left of s-dead", undefined])
    })
  ))

it("is left where the record of its session does not read", () =>
  leftBehind((system) =>
    Effect.gen(function*() {
      const session = path.join(OWNER.root, "mcp", OWNER.session)
      fs.mkdirSync(session, { recursive: true })
      fs.writeFileSync(path.join(session, "session.json"), "{}")
      yield* StandingLanes.on(OWNER.locks)
      expect(recorded()).toHaveLength(1)
      expect(system.signalCode).toBeNull()
      fs.rmSync(session, { recursive: true })
      yield* StandingLanes.on(OWNER.locks)
    })
  ))

it("is ended where its session died, once somebody asks which lanes stand", () =>
  leftBehind(() => Effect.map(StandingLanes.on(["127.0.0.1:5161"]), (standing) => expect(standing).toEqual([]))))
