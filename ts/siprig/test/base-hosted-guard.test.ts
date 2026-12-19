/**
 * The base's guard on a hosted lane whose element takes each side at an
 * address of its own: once its runner is ready, a called side nothing is
 * bound at refuses the stand, and the runner it stood is stopped; a called
 * side a socket holds lets it run. A lane of one address probes nothing.
 * The runner is a stand-in that prints the ready line, binds nothing and
 * runs until killed, its pid written where the test reads it. A standing
 * lane's system is attached to as found, no runner started: refused at once,
 * naming the address and how to bring it up, where its address, or its
 * called side where apart, is this host's by the route lookup and nothing is
 * bound there; attached where a socket holds it, where the address is
 * another host's whatever a bind there would say, and where the lane states
 * it is not probed.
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
import {
  calledSideRefusalOf,
  heldHere,
  HOST_PROBE,
  RUNNER_PART,
  type StandingProbe,
  standingRefusalOf,
  standSut
} from "../src/base-hosted-lane.ts"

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

/**
 * A standing lane of the base whose system takes SIP at `ingress` from the
 * caller's side and at `called` from the called side, naming no part,
 * stating how to bring it up and, where `probe` is stated, whether it is
 * probed.
 */
const standingOf = (ingress: string, called = ingress, probe?: boolean): LaneView.Hosted => ({
  kind: "hosted",
  id: "reference",
  backendMode: "none",
  chain: { elements: [{ name: "b2bua", caller_side: ingress, called_side: called, media: false, call_id: "replaced" }], media: false },
  sip: { lifecycle: "standing", ingress, description: "reference" },
  loaded: {
    lane: { sip: { lifecycle: "standing", up: "start the system under test by hand", ...(probe === undefined ? {} : { probe }) } },
    parts: new Map()
  }
}) as unknown as LaneView.Hosted

/** The refusal `standingRefusalOf` answers for `lane` where the host's probe is `probe`. */
const refusedWith = (lane: LaneView.Hosted, probe: StandingProbe) => Effect.runPromise(standingRefusalOf(lane, probe))

/** A probe on which every address is this host's, a bind at it answering `bound`. */
const everyHostHere = (bound: boolean): StandingProbe => ({ heldHere: () => Effect.succeed(true), boundAt: () => Effect.succeed(bound) })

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

  it("holds a loopback or unspecified address as this host's, and a documentation address as another host's", async () => {
    const here = (host: string) => Effect.runPromise(heldHere(host))
    expect(await Promise.all(["127.0.0.1", "127.0.0.2", "::1", "0.0.0.0", "::"].map(here))).toEqual([true, true, true, true, true])
    expect(await Promise.all(["192.0.2.20", "2001:db8::20"].map(here))).toEqual([false, false])
  })

  it("holds an address the route lookup answers from itself in any spelling of it, an IPv4-mapped one apart from its IPv4 address", async () => {
    const answering = (source: string | undefined) => (host: string) => Effect.runPromise(heldHere(host, () => Effect.succeed(source)))
    const v6 = answering("2001:db8::1")
    expect(await Promise.all(["2001:db8::1", "2001:db8:0:0::1", "2001:DB8::1", "2001:0db8:0000:0000:0000:0000:0000:0001"].map(v6)))
      .toEqual([true, true, true, true])
    expect(await Promise.all(["2001:db8::2", "2001:db8:1::1"].map(v6))).toEqual([false, false])
    const mapped = answering("::ffff:192.0.2.20")
    expect(await Promise.all(["::ffff:192.0.2.20", "::ffff:c000:214", "0:0:0:0:0:FFFF:C000:0214"].map(mapped))).toEqual([true, true, true])
    expect(await Promise.all(["192.0.2.20", "::ffff:192.0.2.21"].map(mapped))).toEqual([false, false])
    expect(await answering("192.0.2.20")("::ffff:192.0.2.20")).toBe(false)
    expect(await answering(undefined)("2001:db8::1")).toBe(false)
  })

  it("probes for a listener at a standing lane's address of this host alone, whatever a bind at another host's would say", async () => {
    const lane = (ingress: string) => standingOf(ingress)
    for (const boundAt of [() => Effect.succeed(false), () => Effect.fail(new Error("a bind at it: EADDRNOTAVAIL"))]) {
      const probe: StandingProbe = { heldHere: HOST_PROBE.heldHere, boundAt }
      expect(await refusedWith(lane("192.0.2.20:5060"), probe)).toBeNull()
    }
    expect(await refusedWith(lane("127.0.0.1:5160"), { heldHere: HOST_PROBE.heldHere, boundAt: () => Effect.succeed(false) })).toBe(
      "reference: nothing takes SIP at 127.0.0.1:5160: its system is standing, and the rig starts none — start the system under test by hand"
    )
    expect(await refusedWith(lane("127.0.0.1:5160"), everyHostHere(true))).toBeNull()
  })

  it("refuses a two-sided standing lane whose called side nothing is bound at, its caller side held, naming the called side", async () => {
    const socket = await held()
    const down = await free()
    try {
      expect(await refusedWith(standingOf(socket.address, down), HOST_PROBE)).toBe(
        `reference: nothing takes SIP at ${down}: its system is standing, and the rig starts none — start the system under test by hand`
      )
      expect(await refusedWith(standingOf(socket.address, socket.address), HOST_PROBE)).toBeNull()
    } finally {
      await socket.release()
    }
  })

  it("attaches to a standing lane stating it is not probed as found, nothing bound at its address, starting nothing", async () => {
    const down = await free()
    const { pidFile, stand } = stood(standingOf(down, down, false), "unprobed")
    const handle = await Effect.runPromise(stand)
    expect(handle?.metrics).toBeUndefined()
    expect(existsSync(pidFile), "no runner was started").toBe(false)
    await Effect.runPromise(handle!.stop)
    const probed = await Effect.runPromise(Effect.result(stood(standingOf(down, down, true), "probed").stand))
    expect(Result.isFailure(probed) ? probed.failure.message : "stood").toBe(
      `reference: nothing takes SIP at ${down}: its system is standing, and the rig starts none — start the system under test by hand`
    )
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
