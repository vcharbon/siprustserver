/**
 * Who waits for whom among replays. The lane's lock is on the addresses its
 * file states: two lanes sharing one wait, two that share none do not, and a
 * lane on a simulated clock or stated not exclusive takes nothing. The load
 * limit is among large replays alone: a small one never waits for it nor
 * holds one back. A wait and a refusal say which of the two it is, and for
 * whom. A lane is held by a batch from before its system stands until it is
 * down, and no longer.
 */
import { NodeServices } from "@effect/platform-node"
import { Attachments, Batches } from "@sip/store"
import * as Deferred from "effect/Deferred"
import * as Effect from "effect/Effect"
import * as Fiber from "effect/Fiber"
import * as Layer from "effect/Layer"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, beforeEach, describe, expect, it } from "vitest"
import { LaneHosting, Roots } from "../src/deployment/index.js"
import * as LaneUse from "../src/lane-use.js"
import * as Pressure from "../src/pressure.js"
import * as LaneBatch from "../src/replay/lane-batch.js"
import * as Session from "../src/session.js"

const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), "corpus-session-test-"))
afterAll(() => fs.rmSync(ROOT, { recursive: true, force: true }))

let locks = ""
beforeEach(() => {
  locks = fs.mkdtempSync(path.join(ROOT, "locks-"))
})

const LANES: Readonly<Record<string, LaneHosting.Lane>> = {
  left: { clock: "real", exclusive: true, addresses: ["127.0.0.1:5160", "127.0.0.1:8080"] },
  right: { clock: "real", exclusive: true, addresses: ["127.0.0.1:5161", "127.0.0.1:8080"] },
  apart: { clock: "real", exclusive: true, addresses: ["127.0.0.1:5162"] },
  unstated: { clock: "real", exclusive: true },
  shared: { clock: "real", exclusive: false, addresses: ["127.0.0.1:5160"] },
  simulated: LaneHosting.NEUTRAL_LANE
}

const services = () =>
  Layer.mergeAll(
    NodeServices.layer,
    LaneHosting.layerWith({
      lanes: Object.keys(LANES),
      lane: (lane) => Effect.succeed(LANES[lane]!),
      standBatch: () => Effect.succeed(undefined),
      standSut: () => Effect.succeed(undefined),
      preflight: () => Effect.succeed(null)
    }),
    Roots.layerWith({
      paths: () => Effect.die("unused"),
      pcapRoots: Effect.succeed([]),
      locks: Effect.succeed(locks),
      bench: Effect.die("unused")
    }),
    Layer.succeed(Pressure.File, "/nonexistent")
  )

type Provided = Layer.Success<ReturnType<typeof services>>

const run = <A, E>(effect: Effect.Effect<A, E, Provided>) => Effect.runPromise(effect.pipe(Effect.provide(services())))

const NOW = { waitMs: 0 }
const LONG = { waitMs: 60_000 }

/** Whether `second` is refused, and with what, while `first` is held; `undefined` where it is not. */
const beside = (
  first: Effect.Effect<unknown, unknown, Effect.Services<ReturnType<typeof Session.forLane>>>,
  second: Effect.Effect<unknown, { readonly message: string }, Effect.Services<ReturnType<typeof Session.forLane>>>
) =>
  run(Effect.scoped(Effect.gen(function*() {
    yield* first
    const refused = yield* Effect.result(Effect.scoped(second))
    return refused._tag === "Failure" ? refused.failure.message : undefined
  })))

const lane = (name: string, what = "a run") => Session.forLane({ lane: name, patience: NOW }, what)
const load = (name: string, cells: number, what = "a run") => Session.forLoad({ lanes: [name], patience: NOW }, cells, what)

describe("the lane's lock", () => {
  it("is one per address: two lanes sharing one wait for each other, by name", async () => {
    const refused = await beside(lane("left", "the first run"), lane("right"))
    expect(refused).toMatch(/^lane right \(127\.0\.0\.1:8080\), held by pid \d+ \(the first run, since .+\): stop it, or run again once it ended$/)
    expect(fs.readdirSync(locks).filter((name) => name.endsWith(".json")), "a refused lane gave back what it had got").toEqual([])
  })

  it("lets two lanes with addresses of their own run together", async () => {
    expect(await beside(lane("left"), lane("apart"))).toBeUndefined()
  })

  it("is on its name where its file states no address", async () => {
    expect(await beside(lane("unstated"), lane("unstated"))).toMatch(/^lane unstated, held by /)
  })

  it("is not taken by a simulated lane, nor by one stated not exclusive", async () => {
    expect(await beside(lane("simulated"), lane("simulated"))).toBeUndefined()
    expect(await beside(lane("left"), lane("shared"))).toBeUndefined()
    expect(await run(Effect.scoped(Effect.andThen(lane("simulated"), Effect.sync(() => fs.readdirSync(locks)))))).toEqual([])
  })
})

describe("the load limit", () => {
  const LARGE = Session.SMALL_RUN_CELLS + 1

  it("keeps two large real-clock replays apart, saying it is for memory", async () => {
    expect(await beside(load("left", LARGE, "the first run"), load("apart", LARGE))).toMatch(
      /^memory: a large replay runs, pid \d+ \(the first run, since .+\): stop it, or run again once it ended$/
    )
  })

  it("lets large simulated replays run together, and none beside a large real-clock one", async () => {
    expect(await beside(load("simulated", LARGE), load("simulated", LARGE))).toBeUndefined()
    expect(await beside(load("simulated", LARGE), load("left", LARGE))).toMatch(/^memory: 1 large replay\(s\) run, pid /)
    expect(await beside(load("left", LARGE), load("simulated", LARGE))).toMatch(/^memory: a large replay runs, pid /)
  })

  it("is nothing to a small replay: it starts beside a large one, and holds none back", async () => {
    const small = Effect.andThen(load("apart", Session.SMALL_RUN_CELLS), lane("apart"))
    expect(await beside(Effect.andThen(load("left", LARGE), lane("left")), small)).toBeUndefined()
    expect(await beside(small, load("left", LARGE))).toBeUndefined()
  })
})

/** The store's services a batch filing no row never reaches for. */
const unfiled = Layer.mergeAll(Layer.succeed(Batches.Service, {} as Batches.Interface), Layer.succeed(Attachments.Service, {} as Attachments.Interface))

/** One batch on `on` as the run `what`, its lane held, `events` told what happens to its system; it drives until `until` is done. */
const batchOn = (on: string, what: string, events: Array<string>, until: Effect.Effect<unknown>, watch?: (who: string | undefined) => Effect.Effect<void>) =>
  LaneBatch.run({
    lane: on,
    hold: LaneUse.taken({ lane: on, patience: LONG }, what, watch),
    stand: { under: ROOT, memoryMax: "1G", cells: 1 },
    host: () => Effect.succeed(undefined),
    sut: () =>
      Effect.sync(() => {
        events.push(`${what} up`)
        return { died: () => undefined, stop: Effect.sync(() => void events.push(`${what} down`)) } as never
      }),
    drive: () => Effect.as(until, { value: undefined, interrupted: 0 })
  }).pipe(Effect.provide(unfiled))

describe("a batch's lane", () => {
  /** The first run's judging ends only once the second batch ran: a lane held through it would never be given. */
  it("is waited for by the next batch, which says for whom, until its system is down and not until it is judged", async () => {
    const events: Array<string> = []
    const said: Array<string | undefined> = []
    await run(Effect.gen(function*() {
      const waits = yield* Deferred.make<void>()
      const stood = yield* Deferred.make<void>()
      const secondDone = yield* Deferred.make<void>()
      const first = yield* Effect.forkChild(Effect.gen(function*() {
        yield* batchOn("left", "first", events, Effect.andThen(Deferred.succeed(stood, undefined), Deferred.await(waits)))
        yield* Deferred.await(secondDone)
        events.push("first judged")
      }))
      yield* Deferred.await(stood)
      yield* batchOn("right", "second", events, Effect.void, (who) => {
        said.push(who)
        return Effect.asVoid(Deferred.succeed(waits, undefined))
      })
      yield* Deferred.succeed(secondDone, undefined)
      yield* Fiber.join(first)
    }))
    expect(events).toEqual(["first up", "first down", "second up", "second down", "first judged"])
    expect(said).toEqual([expect.stringMatching(/^lane right \(127\.0\.0\.1:8080\), held by pid \d+ \(first, /), undefined])
  })

  it("names the runs that were beside it, its own none, and nobody waits", async () => {
    const events: Array<string> = []
    const [left, apart] = await run(Effect.gen(function*() {
      const both = yield* Deferred.make<void>()
      const one = yield* Deferred.make<void>()
      return yield* Effect.all([
        batchOn("left", "first", events, Effect.andThen(Deferred.succeed(one, undefined), Deferred.await(both))),
        batchOn("apart", "second", events, Effect.andThen(Deferred.await(one), Deferred.succeed(both, undefined)))
      ], { concurrency: 2 })
    }))
    expect(left.box.map((line) => [line.name, line.informative, line.message])).toEqual([
      [LaneUse.RUNS_BESIDE, true, expect.stringMatching(/^ran at the same time: second on apart, pid \d+, since [^;]+$/)]
    ])
    expect(apart.box.map((line) => line.message)).toEqual([expect.stringMatching(/^ran at the same time: first on left, pid \d+, since [^;]+$/)])
  })

  it("that did not stand is refused with the run beside it", async () => {
    const refused = await run(Effect.scoped(Effect.gen(function*() {
      yield* LaneUse.taken({ lane: "left", patience: NOW }, "the neighbour")
      return yield* Effect.flip(LaneBatch.run({
        lane: "apart",
        hold: LaneUse.taken({ lane: "apart", patience: NOW }, "the refused"),
        stand: { under: ROOT, memoryMax: "1G", cells: 1 },
        host: (id) => Effect.fail(new LaneHosting.LaneUnready({ lane: id, detail: "bind 127.0.0.1:9 failed" })),
        drive: () => Effect.die("no cell is driven")
      }).pipe(Effect.provide(unfiled)))
    })))
    expect(refused).toMatchObject({ detail: expect.stringMatching(/^bind 127\.0\.0\.1:9 failed; ran at the same time: the neighbour on left, pid /) })
  })
})
