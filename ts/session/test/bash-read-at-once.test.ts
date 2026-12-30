/** What a command writes is read though the process is busy when the command starts. */
import * as Effect from "effect/Effect"
import { setTimeout as turn } from "node:timers/promises"
import { expect, it } from "vitest"
import { bash } from "../src/bash.ts"

const BUSY_MS = 50

/** Holds the event loop until a short command has written and ended. */
const hold = () => {
  const until = performance.now() + BUSY_MS
  while (performance.now() < until);
}

it("gives the whole output of a command that ends before the process has a turn", async () => {
  await turn(1)
  const ran = Effect.runPromise(bash("echo hi", "/", () => {}))
  hold()
  expect(await ran).toMatchObject({ code: 0, output: "hi" })
})
