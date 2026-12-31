/**
 * What a run borrows of a lane that stands, and when the lane stands again: a
 * gate that fails on a system the session stood, a call that was not wired, a
 * stop of the last windows. The batch process and the system are the test's.
 */
import { NodeServices } from "@effect/platform-node"
import { LaneHosting, Roots } from "@sip/corpus"
import type { BatchHost, GatesRead, SutHandle } from "@sip/corpus/replay/batch-protocol"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import { type Stand, stood } from "../src/run-stand.ts"

const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), "run-stand-"))
afterAll(() => fs.rmSync(ROOT, { recursive: true, force: true }))

type CellReport = Effect.Success<ReturnType<BatchHost["run"]>>

const NOTHING = { summary: "", stderr: "", stdout: "", exitCode: 0 } as unknown as CellReport

/** Runs `test` over the stand of a batch process that is `host` where stated, and of a system, `managed` by the session or attached. */
const over = <A>(host: Partial<BatchHost>, managed: boolean, test: (stand: Stand) => Effect.Effect<A>): Promise<A> => {
  const ended: Array<string> = []
  const batch = { died: () => undefined, hangup: () => Effect.void, kill: Effect.sync(() => void ended.push("batch")), pid: process.pid, ...host } as BatchHost
  const system = { died: () => undefined, stop: Effect.sync(() => void ended.push("system")), ...(managed ? { pid: () => process.pid } : {}) } as SutHandle
  const services = Layer.mergeAll(
    NodeServices.layer,
    LaneHosting.layerWith({
      lanes: ["one"],
      lane: () => Effect.succeed(LaneHosting.NEUTRAL_LANE),
      standBatch: () => Effect.succeed(batch),
      standSut: () => Effect.succeed(system),
      preflight: () => Effect.succeed(null)
    }),
    Roots.layerWith({
      paths: () => Effect.die("unused"),
      pcapRoots: Effect.succeed([]),
      locks: Effect.succeed(ROOT),
      bench: Effect.die("unused")
    })
  )
  return Effect.gen(function*() {
    const stand = yield* stood("one", { under: ROOT, cells: 1, provisioned: undefined, variables: undefined }, { session: "s-1", root: ROOT, lane: "one", locks: ["one"] })
    const result = yield* test(stand)
    expect(ended).toEqual([])
    yield* stand.close
    expect(ended.toSorted()).toEqual(["batch", "system"])
    expect(fs.readdirSync(path.join(ROOT, "standing"))).toEqual([])
    return result
  }).pipe(Effect.provide(services), Effect.runPromise)
}

/** One cell of a run on `stand`, and the end of the run. */
const oneRun = (stand: Stand) =>
  Effect.gen(function*() {
    const host = (yield* stand.lend(1, { ended: () => {}, stands: () => {}, failed: () => {} }).host("", { under: ROOT, memoryMax: "", cells: 1 }))!
    const report = yield* host.run("a", undefined, () => {})
    const dirty = yield* host.end
    yield* host.kill
    return { report, dirty }
  }).pipe(Effect.orDie)

const gates = (dirty: string | null) => () => Effect.succeed({ dirty, contexts: null, gates: [] } as unknown as GatesRead)

describe("a lane that stands between runs", () => {
  it("is taken as it is after a run that left it clean", () =>
    over({ run: () => Effect.succeed(NOTHING), gates: gates(null) }, true, (stand) =>
      Effect.gen(function*() {
        expect((yield* oneRun(stand)).dirty).toBeUndefined()
        expect(stand.renewal()).toBeUndefined()
      })))

  it("stands again after a run that left calls in a system the session stood, and not in one it attached to", async () => {
    const left = { run: () => Effect.succeed(NOTHING), gates: gates("2 calls left") }
    const renewal = (stand: Stand) => Effect.map(oneRun(stand), ({ dirty }) => [dirty, stand.renewal()])
    expect(await over(left, true, renewal)).toEqual(["2 calls left", "an earlier run left it dirty: 2 calls left"])
    expect(await over(left, false, renewal)).toEqual(["2 calls left", undefined])
  })

  it("stands again after a call that its wiring failed", () =>
    over({ run: () => Effect.succeed({ ...NOTHING, exitCode: 3, stderr: "environment: lane wiring: no answer" }), gates: gates(null) }, true, (stand) =>
      Effect.gen(function*() {
        yield* oneRun(stand)
        expect(stand.renewal()).toBe("its wiring did not hold in an earlier run")
      })))

  it("ends the wait for what may come late once the calls of the last cell ended, whose verdict stands", async () => {
    const told: Array<unknown> = []
    const report = await over({
      gates: gates(null),
      hangup: (cells) => Effect.sync(() => void told.push(cells)),
      run: (_spec, _injector, settled) =>
        Effect.gen(function*() {
          settled?.()
          while (told.length === 0) yield* Effect.yieldNow
          return { ...NOTHING, exitCode: 5 }
        })
    }, true, (stand) => Effect.map(oneRun(stand), (run) => run.report))
    expect(told).toEqual([["a"]])
    expect(report.exitCode).toBe(0)
  })

  it("leaves a call that a stop cut short as stopped, though it settles like any other", async () => {
    let told = false
    const report = await over({
      gates: gates(null),
      hangup: () => Effect.sync(() => void (told = true)),
      run: (_spec, _injector, settled) =>
        Effect.gen(function*() {
          while (!told) yield* Effect.yieldNow
          settled?.()
          return { ...NOTHING, exitCode: 5 }
        })
    }, true, (stand) => Effect.map(Effect.all([oneRun(stand), stand.host.hangup()], { concurrency: 2 }), ([run]) => run.report))
    expect(report.exitCode).toBe(5)
  })
})
