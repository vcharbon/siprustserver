/**
 * What a real-clock run is told of the box it ran on: the runs that were there
 * while it was, one that ended meanwhile and one whose process died included,
 * an earlier one not; and the CPU pressure, where it was high.
 */
import { NodeServices } from "@effect/platform-node"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, beforeEach, describe, expect, it } from "vitest"
import * as Beside from "../src/beside.js"
import { Roots } from "../src/deployment/index.js"
import * as Pressure from "../src/pressure.js"

const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), "corpus-beside-test-"))
afterAll(() => fs.rmSync(ROOT, { recursive: true, force: true }))

let locks = ""
beforeEach(() => {
  locks = fs.mkdtempSync(path.join(ROOT, "locks-"))
})

const services = () =>
  Layer.mergeAll(
    NodeServices.layer,
    Roots.layerWith({
      paths: () => Effect.die("unused"),
      pcapRoots: Effect.succeed([]),
      locks: Effect.succeed(locks),
      bench: Effect.die("unused")
    })
  )

const run = <A, E>(effect: Effect.Effect<A, E, Layer.Success<ReturnType<typeof services>>>) =>
  Effect.runPromise(effect.pipe(Effect.provide(services())))

/** The files stating a run under the lock root. */
const files = (): ReadonlyArray<string> => fs.readdirSync(path.join(locks, Beside.DIR))

/** A pid no process has: past the kernel's highest. */
const DEAD = 2 ** 22 + 1

const placed = (name: string, statement: object): void => {
  fs.mkdirSync(path.join(locks, Beside.DIR), { recursive: true })
  fs.writeFileSync(path.join(locks, Beside.DIR, name), JSON.stringify(statement))
}

describe("the runs beside a run", () => {
  it("are those there while it was, one that ended before its end included, an earlier one not", async () => {
    const names = await run(Effect.scoped(Effect.gen(function*() {
      yield* Effect.scoped(Beside.stated("earlier", "a"))
      const others = yield* Beside.stated("mine", "b")
      yield* Effect.sleep(5)
      yield* Effect.scoped(Effect.andThen(Beside.stated("meanwhile", "c"), Effect.sleep(5)))
      return yield* others
    })))
    expect(names).toEqual([expect.stringMatching(/^meanwhile on c, pid \d+, since /)])
  })

  it("leave no file once no run is left to read it", async () => {
    await run(Effect.scoped(Beside.stated("first", "a")))
    expect(files()).toHaveLength(1)
    await run(Effect.scoped(Effect.andThen(Beside.stated("second", "a"), Effect.sync(() => expect(files()).toHaveLength(1)))))
  })

  it("lose the file of a dead process at the next run's start, and one that does not read is passed over", async () => {
    placed("dead.json", { pid: DEAD, what: "killed", lane: "a", sinceMs: 1 })
    placed("torn.json", {})
    const names = await run(Effect.scoped(Effect.flatten(Beside.stated("mine", "b"))))
    expect(names).toEqual([])
    expect(files()).not.toContain("dead.json")
  })

  it("name one whose process died meanwhile", async () => {
    const names = await run(Effect.scoped(Effect.gen(function*() {
      const others = yield* Beside.stated("mine", "b")
      yield* Effect.sync(() => placed("dead.json", { pid: DEAD, what: "killed", lane: "a", sinceMs: Date.now() }))
      return yield* others
    })))
    expect(names).toEqual([expect.stringMatching(new RegExp(`^killed on a, pid ${DEAD}, `))])
  })
})

describe("the CPU pressure", () => {
  it("is read off the kernel's count of the time some task waited", () => {
    expect(Pressure.stalledUsOf("some avg10=0.00 avg60=0.10 avg300=0.05 total=1500000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=7\n")).toBe(1_500_000)
    expect(Pressure.stalledUsOf("")).toBeUndefined()
  })

  it("is said as a share of the run's time where it was high, and not at all under that", () => {
    expect(Pressure.noteOf(4_300_000, 10_000)).toBe("the box was short of CPU: some task waited for a core 43 % of the time")
    expect(Pressure.noteOf(2_500_000, 10_000)).toContain("25 %")
    expect(Pressure.noteOf(2_400_000, 10_000)).toBeUndefined()
  })
})
