/**
 * The base's guard on a hosted lane whose element takes each side at an
 * address of its own: once its runner is ready, a called side nothing is
 * bound at refuses the stand, and the runner it stood is stopped; a called
 * side a socket holds lets it run. A lane of one address probes nothing.
 * The runner is a stand-in that prints the ready line, binds nothing and
 * runs until killed, its pid written where the test reads it. A standing
 * lane's system is attached to as found, no runner started: refused at once,
 * naming the address and how to bring it up, where this host binds its
 * address and nothing is bound there; attached where a socket holds it or
 * where the address is another host's.
 */
import { NodeServices } from "@effect/platform-node"
import type { LaneView } from "@sip/rig"
import * as Effect from "effect/Effect"
import * as Result from "effect/Result"
import { createSocket } from "node:dgram"
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import { freeAddresses } from "../../reference-pack/test/hosted-workspace.ts"
import { calledSideRefusalOf, RUNNER_PART, standSut } from "../src/base-hosted-lane.ts"

const INGRESS = "127.0.0.1:5160"
const PART = { metrics: "127.0.0.1:9161", admin: "127.0.0.1:9162" }

/** A managed hosted lane of the base at {@link INGRESS} whose element takes the called side at `calledSide`. */
const laneOf = (calledSide: string): LaneView.Hosted => ({
  kind: "hosted",
  id: "reference",
  backendMode: "none",
  chain: { elements: [{ name: "b2bua", caller_side: INGRESS, called_side: calledSide, media: false, call_id: "replaced" }], media: false },
  sip: { lifecycle: "managed", ingress: INGRESS, description: "reference" },
  loaded: { parts: new Map([[RUNNER_PART, { kind: RUNNER_PART, name: "lab", file: "targets/b2bua-runner/lab.toml", value: PART }]]) }
}) as unknown as LaneView.Hosted

/** A standing lane of the base whose system takes SIP at `ingress`, naming no part, stating how to bring it up. */
const standingOf = (ingress: string): LaneView.Hosted => ({
  kind: "hosted",
  id: "reference",
  backendMode: "none",
  chain: { elements: [{ name: "b2bua", caller_side: ingress, called_side: ingress, media: false, call_id: "replaced" }], media: false },
  sip: { lifecycle: "standing", ingress, description: "reference" },
  loaded: { lane: { sip: { lifecycle: "standing", up: "start the system under test by hand" } }, parts: new Map() }
}) as unknown as LaneView.Hosted

/** A UDP socket held on loopback at a port the OS places: its address, and its release. */
const held = async (): Promise<{ readonly address: string; readonly release: () => Promise<void> }> => {
  const socket = createSocket("udp4")
  await new Promise<void>((resolve, reject) => {
    socket.once("error", reject)
    socket.bind(0, "127.0.0.1", () => resolve())
  })
  return {
    address: `127.0.0.1:${socket.address().port}`,
    release: () => new Promise<void>((resolve) => socket.close(() => resolve()))
  }
}

/** A loopback address nothing is bound at, below the ephemeral range so no bind on port 0 takes it first. */
const free = async (): Promise<string> => (await freeAddresses(["udp"]))[0]!

const dir = mkdtempSync(path.join(tmpdir(), "base-hosted-guard-"))
afterAll(() => rmSync(dir, { recursive: true, force: true }))

/** The stand-in runner: writes its pid to `$STUB_PID`, prints the ready line, then runs until killed. */
const RUNNER = path.join(dir, "runner")
writeFileSync(RUNNER, `#!/bin/sh\necho $$ > "$STUB_PID"\necho "listening UDP"\nexec sleep 3600\n`)
chmodSync(RUNNER, 0o755)

/** Whether a process `pid` runs. */
const alive = (pid: number): boolean => {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

/** The runner of `lane` stood under its own directory `name`, and the file its pid is written to. */
const stood = (lane: LaneView.Hosted, name: string) => {
  const under = path.join(dir, name)
  const pidFile = path.join(dir, `${name}.pid`)
  return { pidFile, stand: standSut(RUNNER, lane, under, { STUB_PID: pidFile }).pipe(Effect.provide(NodeServices.layer)) }
}

describe("the guard on a hosted lane taking each side at an address of its own", () => {
  it("answers nothing where a socket is bound at the called side, nor on a lane of one address", async () => {
    const socket = await held()
    try {
      expect(await Effect.runPromise(calledSideRefusalOf(laneOf(socket.address)))).toBeNull()
    } finally {
      await socket.release()
    }
    expect(await Effect.runPromise(calledSideRefusalOf(laneOf(INGRESS)))).toBeNull()
  })

  it("refuses a called side nothing is bound at, naming it", async () => {
    const called = await free()
    expect(await Effect.runPromise(calledSideRefusalOf(laneOf(called)))).toBe(
      `reference: nothing is bound at its called side ${called} once its runner is ready: the base hands the runner ` +
        "its caller side alone, and a runner taking each side at an address of its own binds its called side from its own configuration"
    )
  })

  it("refuses a called side the host cannot bind at, naming why it cannot be probed", async () => {
    const outcome = await Effect.runPromise(calledSideRefusalOf(laneOf("192.0.2.20:5060")))
    expect(outcome).toMatch(
      /^reference: its called side 192\.0\.2\.20:5060 cannot be probed once its runner is ready: a bind at 192\.0\.2\.20:5060: .*EADDRNOTAVAIL/
    )
  })

  it("fails the stand of a runner leaving the called side unbound, and stops it", async () => {
    const called = await free()
    const { pidFile, stand } = stood(laneOf(called), "unbound")
    const outcome = await Effect.runPromise(Effect.result(stand))
    const pid = Number(readFileSync(pidFile, "utf8").trim())
    const left = alive(pid)
    if (left) process.kill(pid)
    expect(Result.isFailure(outcome) ? outcome.failure.message : "stood").toContain(`nothing is bound at its called side ${called}`)
    expect(left).toBe(false)
  })

  it("refuses a standing lane whose system nothing runs at a local address, naming it and how to bring it up, starting nothing", async () => {
    const down = await free()
    const { pidFile, stand } = stood(standingOf(down), "down")
    const started = Date.now()
    const outcome = await Effect.runPromise(Effect.result(stand))
    expect(Result.isFailure(outcome) ? outcome.failure.message : "stood").toBe(
      `reference: nothing takes SIP at ${down}: its system is standing, and the rig starts none — start the system under test by hand`
    )
    expect(Date.now() - started).toBeLessThan(1000)
    expect(existsSync(pidFile), "no runner was started").toBe(false)
  })

  it("attaches to a standing lane's system as found where a socket holds its address, or where it is on another host", async () => {
    const socket = await held()
    try {
      for (const [ingress, name] of [[socket.address, "up"], ["192.0.2.20:5060", "elsewhere"]] as const) {
        const { pidFile, stand } = stood(standingOf(ingress), name)
        const handle = await Effect.runPromise(stand)
        expect(handle?.metrics, ingress).toBeUndefined()
        expect(existsSync(pidFile), "no runner was started").toBe(false)
        await Effect.runPromise(handle!.stop)
      }
    } finally {
      await socket.release()
    }
  })

  it("stands a runner whose called side a socket holds, and leaves it running until stopped", async () => {
    const socket = await held()
    try {
      const { pidFile, stand } = stood(laneOf(socket.address), "bound")
      const handle = await Effect.runPromise(stand)
      const pid = Number(readFileSync(pidFile, "utf8").trim())
      expect(alive(pid)).toBe(true)
      await Effect.runPromise(handle!.stop)
      expect(alive(pid)).toBe(false)
    } finally {
      await socket.release()
    }
  })
})
