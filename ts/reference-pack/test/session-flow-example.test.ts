/**
 * The example a session gives of a case written with `CallFlow`, run as it is
 * written: a call that a basic case cannot hold, red on a system that lets go
 * of a call after a few messages and green on a sound one.
 */
import { SessionClient } from "@sip/session"
import * as Effect from "effect/Effect"
import { describe, expect, it } from "vitest"
import { skipping } from "./base-route.ts"
import { asked, onReference, opened, type Place, valued } from "./session-harness.ts"

/** The bound of the runner that fails a call of more messages. */
const BOUND = "B2BUA_MAX_MESSAGES_PER_CALL"

/** What the example, evaluated in session `id` of `place`, came to: its status, what it saw in place of each thing it expects, the messages the caller received, and how many forks rang it. */
const exampleRun = (place: Place, id: string) =>
  Effect.gen(function*() {
    const { printed } = yield* Effect.flatMap(asked(place, id, `print(examples("flow"))`), (answer) =>
      answer._tag === "Done" ? Effect.succeed(answer) : Effect.die(new Error(JSON.stringify(answer))))
    const ran = yield* SessionClient.evaluate(place.root, id, printed, { wait: 50, answers: "2 minutes" })
    expect(ran, "the example runs as it is written").toMatchObject({ _tag: "Done" })
    return yield* valued(
      place,
      id,
      `const [one] = (yield* lanes()).find(({ id }) => id === "reference")!.last!.results
const titles = one!.messages.filter(({ leg, direction }) => leg === "A" && direction === "received").map(({ method, status }) => [status, method].filter((word) => word !== undefined).join(" "))
const rung = new Set(one!.messages.filter(({ leg, status }) => leg === "A" && status === 180).map((message) => /tag=([^;]+)/.exec(message.header("To") ?? "")?.[1]))`,
      "({ status: one!.status, titles, forks: rung.size, seen: one!.failures.map(({ seen }) => seen ?? null) })"
    )
  })

describe.skipIf(skipping)("the example of a case of CallFlow", () => {
  it("passes on a sound system: two forks ring reliably, an UPDATE goes before the answer", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const { forks, status, titles } = yield* exampleRun(place, id)
        expect([status, forks]).toEqual(["pass", 2])
        for (const title of ["200 PRACK", "200 UPDATE", "200 INVITE", "200 BYE"]) expect(titles).toContain(title)
      })))

  /** The system refuses the caller and cancels the callee in one instant, on two sockets: either is the first reason. */
  it("fails on a system that lets go of a call after its fifth message", async () => {
    process.env[BOUND] = "5"
    try {
      await onReference((place) =>
        Effect.gen(function*() {
          const { id } = yield* opened(place)
          const { seen, status } = yield* exampleRun(place, id)
          expect([status, seen]).toEqual(["failure", expect.arrayContaining([expect.stringContaining("503 INVITE")])])
        }))
    } finally {
      delete process.env[BOUND]
    }
  })
})
