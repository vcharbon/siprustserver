/**
 * What becomes of a lane that a session keeps standing (ADR-0092 items 8 to
 * 11): held by a run in progress, given to another run between two, stood
 * again after a death or an idle time. `TOOLCHAIN_TEST_SKIP=1` skips the
 * suite.
 */
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { describe, expect, it } from "vitest"
import { SessionClient } from "@sip/session"
import { skipping } from "./base-route.ts"
import { asked, CASES, isThere, onReference, opened, type Place, standing, until, valued } from "./session-harness.ts"

/** Runs a case of `lane: "reference"` in session `id`, and gives its status and what the run says of the lane. */
const ranOnce = (place: Place, id: string) =>
  valued(place, id, `${CASES}const green = yield* run(answered, { lane: "reference" })`, "[green.results[0]?.status, green.notes]")

/** Resolves once the lane's system saw `line` begin a packet. */
const saw = (place: Place, line: string) =>
  until(() => fs.existsSync(place.capture) && fs.readFileSync(place.capture, "latin1").includes(line))

describe.skipIf(skipping)("a lane that a session keeps up", () => {
  it("is refused to another session during a run, whose stop ends its calls, then is given to it", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const [holder, other] = yield* Effect.all([opened(place), opened(place)], { concurrency: 2 })
        const running = yield* asked(place, holder.id, `${CASES}const red = yield* run([held(600_000), held(600_000)], { lane: "reference", concurrency: 1 })\nred`, 0)
        expect(running).toMatchObject({ _tag: "Running" })
        yield* saw(place, "ACK sip:")

        expect(yield* asked(place, other.id, `${CASES}yield* run(answered, { lane: "reference" })`)).toMatchObject({
          _tag: "Failed",
          error: { tag: "LaneHeld", message: expect.stringContaining(`a run of session ${holder.id}`), next: expect.stringContaining("stop") }
        })
        expect(yield* valued(place, other.id, "const seen = yield* lanes()", "seen.map((one) => [one.id, one.state])")).toEqual([["simulated", "free"], ["reference", "held"]])

        const call = running._tag === "Running" ? running.id : ""
        yield* SessionClient.stop(place.root, holder.id, call)
        const [counts, byes] = yield* valued(
          place,
          holder.id,
          `const last = (yield* lanes()).find((one) => one.id === "reference")?.last`,
          `[[last?.failed, last?.stopped], last?.results[0]?.messages.filter((one) => one.method === "BYE" && one.direction === "sent" && one.status === undefined).map((one) => one.leg).sort()]`
        )
        expect(counts).toEqual([0, 2])
        expect(byes).toEqual(["A", "B"])

        const [{ batch, system }] = standing(place) as [ReturnType<typeof standing>[number]]
        expect(yield* ranOnce(place, other.id)).toEqual(["pass", []])
        expect([isThere(batch), isThere(system)]).toEqual([false, false])
        expect(standing(place).map(({ session }) => session)).toEqual([other.id])
        expect(yield* ranOnce(place, holder.id)).toEqual(["pass", [`the lane stood again: it was given to a run of session ${other.id}`]])
      })))

  it("waits for a run of its session on a lane that shares an address, whichever comes first", () =>
    onReference((place) =>
      Effect.gen(function*() {
        fs.copyFileSync(place.lane, path.join(path.dirname(place.lane), "second.toml"))
        const { id } = yield* opened(place)
        const both = `yield* Effect.all([run(answered, { lane: "reference" }), run(answered, { lane: "second" })], { concurrency: 2 })`
        for (const code of [`${CASES}const one = ${both}`, `const one = ${both}`, `const one = ${both}`]) {
          expect(yield* valued(place, id, code, "one.map((run) => run.passed)")).toEqual([1, 1])
          expect(standing(place)).toHaveLength(1)
        }
      })))

  it("goes down on a stop, which ends the run in progress and the one that waits for it", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        yield* asked(place, id, `${CASES}const red = yield* run(held(600_000), { lane: "reference" })`, 0)
        yield* saw(place, "ACK sip:")
        yield* asked(place, id, `import { answered as next } from "./cases.ts"\nconst late = yield* run(next, { lane: "reference" })`, 0)
        const progress = () => valued(place, id, "", `calls().find((one) => one.id === "r2")?.progress ?? ""`)
        while ((yield* progress()) !== "waits for an earlier run of this session on reference") yield* Effect.sleep("20 millis")

        const { said } = yield* SessionClient.stop(place.root, id, "lane:reference")
        expect(said).toBe("the lane reference is down; 2 run(s) on it stopped, the last result is `last` in `lanes()`")
        yield* asked(place, id, `yield* wait("r1")\nyield* wait("r2")`)
        expect(yield* valued(place, id, "", "[red, late].map((run) => run.results[0]?.status)")).toEqual(["stopped", "stopped"])
        expect(standing(place)).toEqual([])
      })))

  it("tells how many calls ring and how many are up, and gives each stopped run by the id of its call after a later one", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        yield* asked(place, id, CASES)
        const long = 600_000
        const cut = (params: { readonly ringsMs: number; readonly holdsMs: number }, progress: string) =>
          Effect.gen(function*() {
            const running = yield* asked(place, id, `yield* run(three(${JSON.stringify(params)}), { lane: "reference" })`, 0)
            const call = running._tag === "Running" ? running.id : expect.fail(JSON.stringify(running))
            yield* valued(place, id, `while (calls().find((one) => one.id === "${call}")?.progress !== "${progress}") yield* Effect.sleep("20 millis")`, "true")
            expect(yield* SessionClient.stop(place.root, id, call)).toMatchObject({ said: `${call} is stopped: \`wait("${call}")\` has its result` })
            return call
          })
        const ringing = yield* cut({ ringsMs: long, holdsMs: 0 }, "0 of 3 cases over on reference, 3 ringing")
        const up = yield* cut({ ringsMs: 0, holdsMs: long }, "0 of 3 cases over on reference, 3 up")
        expect(yield* ranOnce(place, id)).toEqual(["pass", []])
        for (const [call, method] of [[ringing, "CANCEL"], [up, "BYE"]]) {
          const [tag, stopped, ended] = yield* valued(
            place,
            id,
            `const ${call}cut = yield* wait("${call}")
const ${call}run = (${call}cut._tag === "Stopped" ? ${call}cut.value : undefined) as typeof green`,
            `[${call}cut._tag, ${call}run.stopped, ${call}run.results.map((one) => [one.status, one.messages.some((message) => message.method === "${method}")])]`
          )
          expect([tag, stopped, ended]).toEqual(["Stopped", 3, [["stopped", true], ["stopped", true], ["stopped", true]]])
        }
      })))

  it("stands again once its system or its batch process was killed", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        yield* ranOnce(place, id)
        for (const which of ["system", "batch"] as const) {
          const { [which]: pid } = standing(place)[0]!
          process.kill(pid, "SIGKILL")
          yield* until(() => !isThere(pid))
          expect(yield* ranOnce(place, id)).toEqual(["pass", [expect.stringMatching(/^the lane stood again: /)]])
          expect(standing(place)[0]![which]).not.toBe(pid)
        }
      })))

  it("is taken from a session that died, whose processes end first", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const [dead, heir] = yield* Effect.all([opened(place), opened(place)], { concurrency: 2 })
        yield* ranOnce(place, dead.id)
        const { batch, system } = standing(place)[0]!
        process.kill(dead.pid, "SIGKILL")
        expect(yield* ranOnce(place, heir.id)).toEqual(["pass", []])
        expect([isThere(batch), isThere(system)]).toEqual([false, false])
        expect(standing(place).map(({ session }) => session)).toEqual([heir.id])
      })))

  it("goes down after the idle time, and stands again for the next run", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place, { options: { laneIdle: "300 millis" } })
        yield* ranOnce(place, id)
        yield* until(() => standing(place).length === 0)
        expect(yield* ranOnce(place, id)).toEqual(["pass", ["the lane stood again: no run used it for 300ms"]])
      })))

  it("keeps the file it stood with until it is stopped", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        yield* ranOnce(place, id)
        const { system } = standing(place)[0]!
        fs.writeFileSync(place.lane, fs.readFileSync(place.lane, "utf8").replace("concurrency = 4", "concurrency = 2"))
        expect(yield* ranOnce(place, id)).toEqual(["pass", [expect.stringContaining("the file of the lane changed since it stands: `stop` with the target `lane:reference`")]])
        expect(standing(place)[0]!.system).toBe(system)
        expect((yield* SessionClient.stop(place.root, id, "lane:reference")).said).toBe("the lane reference is down")
        expect([standing(place), isThere(system)]).toEqual([[], false])
        expect(yield* ranOnce(place, id)).toEqual(["pass", []])
      })))
})
