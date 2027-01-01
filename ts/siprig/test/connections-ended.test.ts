/** What a reader is told of who ended a connection, of those the system opened and did not secure, and of a limit of siprig's own on taking them. */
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
const loss = (ended: string) => ({ party: PARTY, to: SYSTEM, atMs: 10, ended, againAfterMs: 3 })

it("each connection lost is told with who ended it", () => {
  expect(Connections.linesOf(told({ lost: ["closed", "broken", "dropped"].map(loss) }))).toEqual([
    `the connection of ${PARTY} to ${SYSTEM} was closed by the other end, and opened again after 3 ms`,
    `the connection of ${PARTY} to ${SYSTEM} broke, and opened again after 3 ms`,
    `the connection of ${PARTY} to ${SYSTEM} was let go by siprig, and opened again after 3 ms`
  ])
})

it("a run is told the connections not secured with their reasons and the attempts that found no descriptor, each since the run before", () => {
  const before = told({ unsecured: { untrusted: 1 }, acceptFailures: 5 })
  const now = told({ unsecured: { untrusted: 3, no_certificate: 1 }, acceptFailures: 7 })
  expect(Connections.linesOf(Connections.since(now, before))).toEqual([
    "3 connections the system opened were not secured: untrusted 2, no_certificate 1",
    "siprig tried 2 times to take a connection with no file descriptor left: raise its limit of open files (ulimit -n)"
  ])
  expect(Connections.linesOf(Connections.since(now, now))).toEqual([])
})

it("a fuzz run tells how each connection ended, and the counts of its log's last line", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "connections-ended-"))
  const event = (atMs: number, happened: string) => ({ atMs, party: PARTY, isOwn: true, to: SYSTEM, happened })
  const last = { leftOut: 0, refused: 0, turnedAway: 0, unsecured: { untrusted: 2 }, acceptFailures: 9 }
  fs.writeFileSync(path.join(dir, "connections.jsonl"), [event(7, "opened"), event(10, "closed"), event(13, "opened"), last].map((line) => `${JSON.stringify(line)}\n`).join(""))
  const read = await Effect.runPromise(Effect.provide(FuzzRun.connections(dir), NodeServices.layer))
  fs.rmSync(dir, { recursive: true, force: true })
  expect(read).toEqual({ opened: 2, lost: [loss("closed")], refused: 0, unsecured: { untrusted: 2 }, acceptFailures: 9 })
})
