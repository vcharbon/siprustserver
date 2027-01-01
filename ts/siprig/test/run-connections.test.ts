/** What a reader is told of the connections of a run: those of one run on a lane that stands, and those of a fuzz run off its directory. */
import { NodeServices } from "@effect/platform-node"
import { Connections } from "@sip/contracts"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { expect, it } from "vitest"
import { FuzzRun } from "../src/fuzz-run.ts"

const DIR = path.join(os.tmpdir(), "run-connections-")
const loss = (atMs: number, againAfterMs: number | null) => ({ party: "192.0.2.20:5061", to: "192.0.2.10:5061", atMs, againAfterMs })

it("a run is told what came after the run before it", () => {
  const first = { opened: 2, lost: [loss(10, 3)], refused: 1 }
  const second = { opened: 3, lost: [loss(10, 3), loss(50, null)], refused: 3 }
  expect(Connections.linesOf(Connections.since(first, undefined))).toHaveLength(2)
  expect(Connections.linesOf(Connections.since(second, first))).toEqual([
    "the connection of 192.0.2.20:5061 to 192.0.2.10:5061 was lost, and did not open again",
    "the system tried 2 times to connect to a party that does not listen: each attempt was refused"
  ])
  expect(Connections.linesOf(Connections.since(second, second))).toEqual([])
})

it("a fuzz run tells each connection lost, when it opened again, and the attempts refused; one with no connection tells nothing", async () => {
  const dir = fs.mkdtempSync(DIR)
  const event = (atMs: number, isOwn: boolean, happened: string) =>
    JSON.stringify({ atMs, party: "192.0.2.20:5061", isOwn, to: isOwn ? "192.0.2.10:5061" : "192.0.2.10:40000", happened })
  const read = Effect.runPromise(Effect.provide(FuzzRun.connections(dir), NodeServices.layer))
  expect(await read).toBeUndefined()
  fs.writeFileSync(path.join(dir, "connections.jsonl"), [event(1, true, "opened"), event(5, true, "broken"), event(6, false, "refused"), event(9, true, "opened"), `{"leftOut":4}`, ""].join("\n"))
  const told = await Effect.runPromise(Effect.provide(FuzzRun.connections(dir), NodeServices.layer))
  fs.rmSync(dir, { recursive: true, force: true })
  expect(told).toEqual({ opened: 2, lost: [{ ...loss(5, 4), ended: "broken" }], refused: 1, leftOut: 4 })
})

it("a fuzz run whose log has no last line counts the connections not secured off its events", async () => {
  const dir = fs.mkdtempSync(DIR)
  const event = { atMs: 1, party: "192.0.2.20:5061", isOwn: false, to: "192.0.2.10:40000", happened: "unsecured" }
  fs.writeFileSync(path.join(dir, "connections.jsonl"), ["untrusted", "dates", "slow", "untrusted"].map((why) => `${JSON.stringify({ ...event, why })}\n`).join(""))
  const told = await Effect.runPromise(Effect.provide(FuzzRun.connections(dir), NodeServices.layer))
  fs.rmSync(dir, { recursive: true, force: true })
  expect(told).toEqual({ opened: 0, lost: [], refused: 0, unsecured: { untrusted: 2, dates: 1 }, slow: 1 })
})
