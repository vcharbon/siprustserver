/**
 * What a session's `run` says of a case that did not pass: its status, and
 * reasons that name the message or the claim they are about. The cases run on
 * the simulated lane. `TOOLCHAIN_TEST_SKIP=1` skips the suite.
 */
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { describe, expect, it } from "vitest"
import { skipping } from "./base-route.ts"
import { CASES, onReference, opened, valued } from "./session-harness.ts"

interface Said {
  readonly status: string
  readonly failures: ReadonlyArray<{ readonly check: string; readonly expected?: string; readonly seen?: string }>
  readonly passed: number
  /** What the run shows of itself. */
  readonly shown: string
}

/** What a run of the case `name` says, its waits bounded by 2 s. */
const said = (name: string): Promise<Said> =>
  onReference((place) =>
    Effect.gen(function*() {
      for (const file of ["session-cases.ts", "verdict-cases.ts"]) {
        fs.copyFileSync(path.join(import.meta.dirname, "fixtures", file), path.join(place.workspace, file))
      }
      const { id } = yield* opened(place)
      return yield* valued(
        place,
        id,
        `${CASES}import { claimed, hopless, refused, unended } from "./verdict-cases.ts"
import { inspect } from "node:util"
const red = yield* run(${name}, { lane: "simulated", within: 2 })`,
        "{ status: red.results[0]?.status, failures: red.results[0]?.failures, passed: red.passed, shown: inspect(red) }"
      )
    }))

describe.skipIf(skipping)("a case that did not pass", () => {
  it("is skipped where nothing on its lane answers one of its claims, each named with what would", async () => {
    const { failures, passed, status } = await said("claimed")
    expect([status, passed]).toEqual(["skipped", 0])
    expect(failures).toEqual([
      { check: "claim nothing", seen: expect.stringContaining("no collector named nothing") },
      { check: "claim sut-log", seen: expect.stringContaining("runner-log") }
    ])
  })

  it("is an error that says first why no call was judged", async () => {
    const { failures, shown, status } = await said("refused")
    const why = "step \"s4\" states both a method and a status"
    expect(status).toBe("error")
    expect(failures[0]).toEqual({ check: "run", seen: expect.stringContaining(why) })
    expect(shown).toContain(why)
  })

  it("names the message whose field differs", async () => {
    expect((await said("wrong")).failures).toEqual([{ check: "A final status", expected: "404", seen: "486" }])
  })

  it("names the message that never came", async () => {
    expect((await said("silent")).failures[0]).toEqual({
      check: "B INFO expect-timed-out",
      expected: "INFO",
      seen: expect.stringContaining("the run's `within` of 2 s ran out")
    })
  })

  it("names the message that came in place of the one it waits for", async () => {
    expect((await said("hopless")).failures).toEqual([{ check: "A 180 unmatched-datagram", expected: "180 INVITE", seen: "483 INVITE (Too Many Hops)" }])
  })

  it("ends the wait for a call nobody ends as `within` says", async () => {
    const { failures, status } = await said("unended")
    expect(status).toBe("failure")
    expect(failures[0]).toEqual({ check: "settle-timed-out", seen: expect.stringContaining("the run's `within` of 2 s ran out") })
  })
})
