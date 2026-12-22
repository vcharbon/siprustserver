/** The run text's lane is the run's own: its row's, else its cells', whatever lane the site is configured on. */
import { Effect } from "effect"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import type { RunWindow } from "../src/run-window.ts"
import { values } from "./fixture-pack.ts"
import { get } from "./server.ts"

let sessions = ""
beforeAll(() => {
  sessions = fs.mkdtempSync(path.join(os.tmpdir(), "site-run-lane-"))
  const cell = path.join(sessions, "smoke", "run7", "a-call__pivot-replay__dark")
  fs.mkdirSync(cell, { recursive: true })
  fs.writeFileSync(path.join(cell, "pivot.json"), "{}")
  fs.writeFileSync(path.join(cell, "verdict.json"), `{"status":"ok"}`)
})
afterAll(() => fs.rmSync(sessions, { recursive: true, force: true }))

const window: RunWindow.Window = { startedAt: "2026-12-01T00:00:00.000Z", finishedAt: "2026-12-01T00:01:00.000Z", source: "runs row 7" }

/** The text of the run, its window read as `read`; the lane its report is asked on. */
const textOf = async (read: RunWindow.Window) => {
  const answer = await get(
    values({ sessions }),
    {
      runWindow: { of: () => Effect.succeed(read) },
      runs: { standing: () => Effect.succeed(null), forced: () => Effect.succeed(new Map()) },
      cuts: { standing: () => Effect.succeed(null) }
    },
    "/api/triage/smoke/runs/run7/text?cell=a-call__pivot-replay__dark",
    sessions
  )
  expect(answer.status, answer.body).toBe(200)
  return answer.body
}

describe("the run text's lane line", () => {
  it("is the lane the run's row states", async () => {
    expect(await textOf({ ...window, lane: "hosted" })).toMatch(/^lane: hosted$/m)
  })

  it("is the lane its cells name where the store holds no row", async () => {
    expect(await textOf(window)).toMatch(/^lane: dark$/m)
  })
})
