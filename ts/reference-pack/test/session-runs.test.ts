/**
 * What a session's `run` gives on the pack's lanes (ADR-0092 items 7 to 10):
 * runs that share the lane's stand, results as objects, the bound of the
 * waits, two lanes side by side. `TOOLCHAIN_TEST_SKIP=1` skips the suite.
 */
import * as Effect from "effect/Effect"
import { sessionModule } from "@sip/siprig/base-session-module"
import { describe, expect, it } from "vitest"
import { skipping } from "./base-route.ts"
import { asked, CASES, onReference, opened, standing, valued } from "./session-harness.ts"

describe.skipIf(skipping)("the runs of a session", () => {
  it("share what stands of a lane, each judged on its own calls", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const first = yield* valued(place, id, `${CASES}const red = yield* run(wrong, { lane: "reference" })`, "red.results[0]?.status")
        const before = standing(place)
        const second = yield* valued(
          place,
          id,
          `const green = yield* run([answered, busy], { lane: "reference", times: 2 })`,
          "[green.results.map((one) => [one.case, one.status]), green.openBefore, green.notes]"
        )
        expect(first).toBe("failure")
        expect(yield* asked(place, id, "output(\"r1\")"), "nothing of the lane's processes").toMatchObject({ value: "\"failure\"\n" })
        expect(second).toEqual([[["answered", "pass"], ["busy", "pass"], ["answered-2", "pass"], ["busy-2", "pass"]], 0, []])
        expect(before).toHaveLength(1)
        expect(standing(place)).toEqual(before)
      })))

  it("start as the examples the module gives", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        for (const { code } of sessionModule.examples) {
          expect(yield* asked(place, id, code)).toMatchObject({ _tag: "Done", printed: expect.not.stringMatching(/failure|error/) })
        }
      })))

  it("tell why a case failed, with its messages and its ladder", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const [failures, final, ladder, shown] = yield* valued(
          place,
          id,
          `${CASES}import { inspect } from "node:util"
const red = yield* run(wrong, { lane: "reference" })
const one = red.results[0]!
const last = one.messages.find((message) => message.leg === "A" && message.status === 486)`,
          `[one.failures, [last?.direction, last?.method, last?.header("cseq"), last?.header("t") === last?.header("To")], one.ladder(), inspect(red)]`
        )
        expect(failures).toEqual([{ check: "A final status", expected: "404", seen: "486" }])
        expect(final).toEqual(["received", "INVITE", "1 INVITE", true])
        expect(ladder).toMatch(/SUT -> caller \| 486 Busy Here/)
        expect(shown).toBe("reference: 0 passed, 1 failed\n  failure wrong: A final status: expected 404, seen 486")
      })))

  it("refuse a case whose document does not hold, naming the place in it", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const refused = yield* asked(
          place,
          id,
          `${CASES}const flow = answered.document.flow.map((node) => "delay" in node ? { ...node, delay: { ...node.delay, from: "nowhere" } } : node)
yield* run({ ...answered, document: { ...answered.document, flow } } as typeof answered, { lane: "simulated" })`
        )
        expect(refused).toMatchObject({
          _tag: "Failed",
          error: { tag: "CaseBroken", defect: false, message: expect.stringMatching(/^answered is no valid document: [^]*\["delay"\]\["from"\]/) }
        })
      })))

  it("wait for a message that never comes as long as `within` says, beside the waits the case states", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const [seen, bye] = yield* valued(
          place,
          id,
          `${CASES}const red = yield* run(silent, { lane: "simulated", within: 2 })
const one = red.results[0]!`,
          `[one.failures.map((failure) => failure.seen), one.messages.find((message) => message.method === "BYE")?.at]`
        )
        expect(seen).toEqual([expect.stringContaining("the run's `within` of 2 s ran out")])
        expect(bye).toBeGreaterThanOrEqual(2)
        expect(bye).toBeLessThan(3)
        expect(yield* valued(place, id, `const green = yield* run(held(5000), { lane: "simulated", within: 2 })`, "green.passed")).toBe(1)
      })))

  it("go on two lanes side by side, and compare", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const both = `{ concurrency: 2 }`
        const across = yield* asked(
          place,
          id,
          `${CASES}const one = yield* Effect.all([run([answered, busy], { lane: "simulated" }), run([answered, busy], { lane: "reference" })], ${both})
compare(one[0], one[1])`
        )
        expect(across, "nothing of how the rig reaches a lane").toMatchObject({ _tag: "Done", value: "a is simulated, b is reference: 2 case(s) the same, 0 different" })
        const dialled = yield* asked(
          place,
          id,
          `const elsewhere = yield* run(dialling("carol"), { lane: "reference" })
compare(one[0].results[0]!, elsewhere.results[0]!)`
        )
        expect(dialled).toMatchObject({ _tag: "Done", value: expect.stringMatching(/^different answered[^]*A INVITE: request-uri "sip:bob@<host>[^]*sip:carol@/) })
        const again = yield* asked(place, id, `const two = yield* run([answered, busy], { lane: "reference" })\ncompare(one[1], two)`)
        expect(again).toMatchObject({ _tag: "Done", value: "a is reference, b is reference: 2 case(s) the same, 0 different" })
        const other = yield* asked(place, id, "compare(one[0].results[0]!, one[1].results[1]!)")
        expect(other).toMatchObject({ _tag: "Done", value: expect.stringMatching(/A 486 INVITE: in b alone\n[^]*A BYE: in a alone/) })
      })))
})
