/** What a reader is told of the connections a run began without, of what the log leaves out, and of a limit of siprig's own. */
import { NodeServices } from "@effect/platform-node"
import { Connections } from "@sip/contracts"
import * as Effect from "effect/Effect"
import * as Schema from "effect/Schema"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { expect, it } from "vitest"
import { FuzzRun } from "../src/fuzz-run.ts"

const PARTY = "192.0.2.20:5061"
const SYSTEM = "192.0.2.10:5061"

const told = (stated: object) => Schema.decodeUnknownSync(Connections.Told)({ opened: 1, lost: [], refused: 0, ...stated })
const loss = { party: PARTY, to: SYSTEM, atMs: 10, againAfterMs: null }

it("a run begun after the connection was lost is told it is not open, and not that it was lost again", () => {
  const before = told({ lost: [loss] })
  const now = told({ lost: [loss], notOpen: [{ party: PARTY, to: SYSTEM, why: "nobody took the connection" }] })
  expect(Connections.linesOf(Connections.since(now, before))).toEqual([`the connection of ${PARTY} to ${SYSTEM} is not open: nobody took the connection`])
  expect(Connections.linesOf(Connections.since(now, undefined))).toEqual([`the connection of ${PARTY} to ${SYSTEM} was lost, and did not open again: nobody took the connection`])
})

it("a run is told how many events are left out and how many connections siprig turned away, each since the run before", () => {
  const before = told({ leftOut: 3, turnedAway: 1 })
  const now = told({ leftOut: 5, turnedAway: 3 })
  expect(Connections.linesOf(Connections.since(now, before))).toEqual([
    "2 events of the connections the system opened are not written down",
    "siprig closed 2 connections the system opened, for a limit of its own: a message lost with them is no fault of the system"
  ])
  expect(Connections.linesOf(Connections.since(now, now))).toEqual([])
})

it("a handshake too slow is told apart, laid to neither side", () => {
  const now = told({ slow: 3, unsecured: { untrusted: 1 } })
  expect(Connections.linesOf(Connections.since(now, told({ slow: 1 })))).toEqual([
    "1 connection the system opened was not secured: untrusted 1",
    "2 connections the system opened were not secured in time: which side was slow is not known"
  ])
  expect(Connections.linesOf(Connections.since(now, now))).toEqual([])
})

it("a fuzz run whose log leaves events out tells how many, and every refusal all the same", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "connections-told-"))
  const refused = { atMs: 6, party: PARTY, isOwn: false, to: "192.0.2.10:40000", happened: "refused" }
  fs.writeFileSync(path.join(dir, "connections.jsonl"), [refused, { leftOut: 4, refused: 5, turnedAway: 2, slow: 7 }].map((line) => `${JSON.stringify(line)}\n`).join(""))
  const read = await Effect.runPromise(Effect.provide(FuzzRun.connections(dir), NodeServices.layer))
  fs.rmSync(dir, { recursive: true, force: true })
  expect(read).toEqual({ opened: 0, lost: [], refused: 5, leftOut: 4, turnedAway: 2, slow: 7 })
})
