/**
 * What the harness writes to a batch process beside its cells, over a fake
 * child: a hangup, whose cells answer their own lines, and a gates ask,
 * answered by its number. A cell's run interrupted hangs its call up and reads
 * its line before anything else of the batch is stopped.
 */
import { Batch } from "@sip/contracts"
import * as Effect from "effect/Effect"
import * as Fiber from "effect/Fiber"
import { EventEmitter } from "node:events"
import type { ChildProcessWithoutNullStreams } from "node:child_process"
import { PassThrough } from "node:stream"
import { describe, expect, it, vi } from "vitest"
import { attach, type AttachOptions } from "../src/replay-batch.js"

/** A ready batch process whose stdout the test writes, and what it got: `did` lists its stdin lines and its signals, in order. */
const batch = async (options: Partial<AttachOptions> = {}) => {
  const child = Object.assign(new EventEmitter(), {
    stdin: new PassThrough(),
    stdout: new PassThrough(),
    stderr: new PassThrough(),
    kill: (signal: string) => {
      did.push(signal)
      setImmediate(() => child.emit("close", null, signal))
      return true
    }
  })
  const did: Array<string> = []
  child.stdin.on("data", (chunk: Buffer) => did.push(...chunk.toString().split("\n").filter((line) => line !== "")))
  const say = (value: unknown) => child.stdout.write(`${JSON.stringify(value)}\n`)
  const { ready, host } = attach(child as unknown as ChildProcessWithoutNullStreams, "a-lane", {
    endWithin: 60_000,
    servedLine: () => "",
    ...options
  })
  say({ ready: {} })
  await Effect.runPromise(ready)
  return { child, host, did, say }
}

const HUNG_UP = "stopped: told to hang up; no call left open"

describe("a hangup", () => {
  it("hangs up the call of an interrupted run and reads its line before the process is killed", async () => {
    const { host, did, say } = await batch()
    const running = Effect.runFork(host.run("/specs/a.json"))
    await vi.waitFor(() => expect(did).toEqual(["/specs/a.json"]))
    const stopped = Effect.runPromise(Effect.andThen(Fiber.interrupt(running), host.kill))
    await vi.waitFor(() => expect(did.slice(1)).toEqual([JSON.stringify({ hangup: { specs: ["/specs/a.json"] } })]))
    say({ cell: { spec: "/specs/a.json", exit: 5, summary: HUNG_UP } })
    await stopped
    expect(did.slice(2)).toEqual(["SIGTERM"])
  })

  it("comes before the SIGTERM of a kill, which waits for the line of each cell still running", async () => {
    const { host, did, say } = await batch()
    const running = Effect.runPromise(host.run("/specs/a.json"))
    await vi.waitFor(() => expect(did).toEqual(["/specs/a.json"]))
    const killed = Effect.runPromise(host.kill)
    await vi.waitFor(() => expect(did.length).toBeGreaterThan(1))
    expect(did.slice(1)).toEqual([JSON.stringify({ hangup: {} })])
    say({ cell: { spec: "/specs/a.json", exit: 5, summary: HUNG_UP } })
    await killed
    expect((await running).outcome._tag).toBe("stopped")
    expect(did.slice(2)).toEqual(["SIGTERM"])
  })

  it("hangs up every running cell, each run resolving on its own line as stopped", async () => {
    const { host, did, say } = await batch()
    const runs = ["/specs/a.json", "/specs/b.json"].map((spec) => Effect.runPromise(host.run(spec)))
    await vi.waitFor(() => expect(did).toHaveLength(2))
    const told = Effect.runPromise(host.hangup())
    await vi.waitFor(() => expect(did.at(-1)).toBe(JSON.stringify({ hangup: {} })))
    for (const spec of ["/specs/a.json", "/specs/b.json"]) say({ cell: { spec, exit: 5, summary: HUNG_UP } })
    await told
    expect((await Promise.all(runs)).map((report) => report.outcome._tag)).toEqual(["stopped", "stopped"])
  })

  it("waits no longer than its bound for a line that never comes", async () => {
    const { host, did } = await batch({ hangUpWithin: 20 })
    void Effect.runPromise(host.run("/specs/a.json"))
    await vi.waitFor(() => expect(did).toEqual(["/specs/a.json"]))
    await Effect.runPromise(host.hangup())
    expect(did.at(-1)).toBe(JSON.stringify({ hangup: {} }))
  })

  it("waits no longer than the process lives", { timeout: 5_000 }, async () => {
    const { child, host, did } = await batch()
    void Effect.runPromise(host.run("/specs/a.json"))
    await vi.waitFor(() => expect(did).toEqual(["/specs/a.json"]))
    const told = Effect.runPromise(host.hangup(["/specs/a.json"]))
    await vi.waitFor(() => expect(did).toHaveLength(2))
    child.emit("close", 143, null)
    await told
  })
})

describe("a gates ask", () => {
  it("resolves on the answer to its own number, the batch's end stating its own gates still", async () => {
    const { host, did, say } = await batch()
    const first = Effect.runPromise(host.gates())
    const second = Effect.runPromise(host.gates())
    await vi.waitFor(() => expect(did).toEqual([1, 2].map((ask) => JSON.stringify({ gates: { ask } }))))
    const gate = (answer: string) => [{ name: "reap", answer }]
    say({ gates: { ask: 2, dirty: null, gates: gate("pass") } })
    say({ gates: { ask: 1, dirty: "the SUT never reaped", gates: gate("fail") } })
    expect([(await first).dirty, (await second).dirty]).toEqual(["the SUT never reaped", null])
    const ending = Effect.runPromise(host.end)
    say({ end: { dirty: null, gates: gate("not-checked") } })
    expect(await ending).toBeUndefined()
    expect(host.endGates?.()).toEqual(gate("not-checked"))
  })

  it("fails on the process's death, and on an answer that does not decode", async () => {
    const dying = await batch()
    const unanswered = Effect.runPromise(Effect.flip(dying.host.gates()))
    dying.child.emit("close", 143, null)
    expect(await unanswered).toContain("exited 143")
    const garbling = await batch()
    const misread = Effect.runPromise(Effect.flip(garbling.host.gates()))
    garbling.say({ gates: { ask: 1, dirty: 7 } })
    expect(await misread).toContain("gates line that does not decode")
  })
})

describe("the calls lines", () => {
  it("tell the run of their own cell how its calls stand, one that does not read told to nobody", async () => {
    const { host, did, say } = await batch()
    const heard: Array<string> = []
    const runs = ["a", "b"].map((name) =>
      Effect.runPromise(host.run(`/specs/${name}.json`, undefined, undefined, (state) => void heard.push(`${name} ${state}`))))
    await vi.waitFor(() => expect(did).toHaveLength(2))
    const states: ReadonlyArray<readonly [string, string]> = [["a", "ringing"], ["b", "ringing"], ["a", "gone"], ["a", "up"], ["b", "over"]]
    for (const [name, state] of states) say({ calls: { spec: `/specs/${name}.json`, state } })
    for (const name of ["a", "b"]) say({ cell: { spec: `/specs/${name}.json`, exit: 0, summary: "" } })
    expect((await Promise.all(runs)).map((report) => report.exitCode)).toEqual([0, 0])
    expect(heard).toEqual(["a ringing", "b ringing", "a up", "b over"])
  })
})

describe("the protocol's lines", () => {
  it("read a gates answer as the end's fields under the number of its ask", () => {
    const line = { gates: { ask: 3, dirty: null, gates: [{ name: "reap", answer: "pass" }] } }
    expect(Batch.readLine(JSON.stringify(line))).toEqual({ _tag: "line", line })
  })
})
