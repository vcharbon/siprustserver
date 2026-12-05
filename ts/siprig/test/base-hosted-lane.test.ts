/**
 * The base's hosted lane is refused before it is driven where the base
 * cannot host it: a lane serving a backend its B2BUA runner never asks, a
 * lane whose element takes each side at an address of its own on an
 * unspecified side or with a `sip-capture` part, a managed lane naming no
 * `b2bua-runner` part (a standing one may), a part lacking an address the base
 * stands the runner with, a `runner-log`, `runner-pid`, `sip-capture` or
 * `cdr-file` part lacking its file or named by a standing lane, whose runner
 * the base does not start. A lane stating all of it is hosted, its runner
 * standalone at the lane's ingress, capturing to the `sip-capture` part's
 * file and writing its call records to the `cdr-file` part's where the lane
 * names them.
 */
import type { LaneView } from "@sip/rig"
import { describe, expect, it } from "vitest"
import { CAPTURE_PART, CDR_PART, hostedRefusalOf, LOG_PART, PID_PART, RUNNER_PART, runnerEnvOf } from "../src/base-hosted-lane.ts"

const PART = { metrics: "127.0.0.1:9161", admin: "127.0.0.1:9162" }
const CAPTURE = { file: "/var/tmp/reference.pcapng" }
const CDR = { file: "/var/tmp/reference.cdr.jsonl" }
const LOG = { file: "/var/tmp/reference.log" }
const PID = { file: "/var/tmp/reference.pid" }

/** What a lane names beside its backend mode: its runner part, its capture, record, log and pid parts, its lifecycle. */
interface Named {
  readonly part?: Record<string, unknown>
  readonly capture?: Record<string, unknown>
  readonly cdr?: Record<string, unknown>
  readonly log?: Record<string, unknown>
  readonly pid?: Record<string, unknown>
  readonly lifecycle?: "managed" | "standing"
  readonly ingress?: string
  readonly calledSide?: string
}

/** A hosted lane serving `mode`, naming the parts `named` states. */
const laneOf = (mode: string, named: Named = {}): LaneView.Hosted => {
  const parts: Array<[string, unknown]> = []
  if (named.part !== undefined) {
    parts.push([RUNNER_PART, { kind: RUNNER_PART, name: "lab", file: "targets/b2bua-runner/lab.toml", value: named.part }])
  }
  if (named.capture !== undefined) {
    parts.push([CAPTURE_PART, { kind: CAPTURE_PART, name: "lab", file: "targets/sip-capture/lab.toml", value: named.capture }])
  }
  if (named.cdr !== undefined) {
    parts.push([CDR_PART, { kind: CDR_PART, name: "lab", file: "targets/cdr-file/lab.toml", value: named.cdr }])
  }
  if (named.log !== undefined) {
    parts.push([LOG_PART, { kind: LOG_PART, name: "lab", file: "targets/runner-log/lab.toml", value: named.log }])
  }
  if (named.pid !== undefined) {
    parts.push([PID_PART, { kind: PID_PART, name: "lab", file: "targets/runner-pid/lab.toml", value: named.pid }])
  }
  const ingress = named.ingress ?? "127.0.0.1:5160"
  const element = { name: "b2bua", caller_side: ingress, called_side: named.calledSide ?? ingress, media: false, call_id: "replaced" }
  return {
    kind: "hosted",
    id: "reference",
    backendMode: mode,
    chain: { elements: [element], media: false },
    sip: { lifecycle: named.lifecycle ?? "managed", ingress },
    loaded: { parts: new Map(parts) }
  } as unknown as LaneView.Hosted
}

describe("the base's hosted lane", () => {
  it("is refused where it serves a backend, naming the mode it must state", () => {
    expect(hostedRefusalOf(laneOf("served", { part: PART }))).toContain(`state [backend] mode = "none"`)
  })

  it("is hosted where its element takes each side at an address of its own, its runner standalone at the caller side alone", () => {
    const lane = laneOf("none", { part: PART, calledSide: "127.0.0.1:5161" })
    expect(hostedRefusalOf(lane)).toBeNull()
    expect(runnerEnvOf(lane, PART)).toEqual({
      B2BUA_MODE: "standalone",
      B2BUA_LISTEN: "127.0.0.1:5160",
      B2BUA_ADVERTISE: "127.0.0.1:5160",
      B2BUA_METRICS: PART.metrics,
      B2BUA_ADMIN: PART.admin
    })
  })

  it("is refused where its element takes each side at an address of its own and either side is unspecified", () => {
    for (const [ingress, calledSide, blank] of [
      ["0.0.0.0:5160", "127.0.0.1:5161", "0.0.0.0:5160"],
      ["127.0.0.1:5160", "[::]:5161", "[::]:5161"]
    ] as const) {
      expect(hostedRefusalOf(laneOf("none", { part: PART, ingress, calledSide }))).toBe(
        `reference: its runner takes SIP on each side at an address of its own, and ${blank} is unspecified: ` +
          "each side states the specific address its datagrams come from"
      )
    }
  })

  it("is refused where its element takes each side at an address of its own and it names a sip-capture part", () => {
    expect(hostedRefusalOf(laneOf("none", { part: PART, capture: CAPTURE, calledSide: "127.0.0.1:5161" }))).toBe(
      `reference: its runner takes SIP on each side at an address of its own, and its ${CAPTURE_PART} part ` +
        "targets/sip-capture/lab.toml captures one socket's datagrams: name none"
    )
  })

  it("is refused where it names no runner part, or a part lacking an address", () => {
    expect(hostedRefusalOf(laneOf("none"))).toContain(`names a ${RUNNER_PART} part`)
    expect(hostedRefusalOf(laneOf("none", { part: { metrics: PART.metrics } }))).toMatch(/targets\/b2bua-runner\/lab\.toml: .*admin/s)
  })

  it("is hosted where it is standing and names no runner part, and refused where it names one lacking an address", () => {
    expect(hostedRefusalOf(laneOf("none", { lifecycle: "standing" }))).toBeNull()
    expect(hostedRefusalOf(laneOf("none", { lifecycle: "standing", part: { metrics: PART.metrics } }))).toMatch(
      /targets\/b2bua-runner\/lab\.toml: .*admin/s
    )
  })

  it("is hosted where it states both, its runner standalone at the lane's ingress", () => {
    const lane = laneOf("none", { part: PART })
    expect(hostedRefusalOf(lane)).toBeNull()
    expect(runnerEnvOf(lane, PART)).toEqual({
      B2BUA_MODE: "standalone",
      B2BUA_LISTEN: "127.0.0.1:5160",
      B2BUA_ADVERTISE: "127.0.0.1:5160",
      B2BUA_METRICS: PART.metrics,
      B2BUA_ADMIN: PART.admin
    })
  })

  it("stands a runner capturing its SIP datagrams to the file the lane's sip-capture part names", () => {
    const lane = laneOf("none", { part: PART, capture: CAPTURE })
    expect(hostedRefusalOf(lane)).toBeNull()
    expect(runnerEnvOf(lane, PART)["B2BUA_CAPTURE"]).toBe(CAPTURE.file)
  })

  it("is refused where its sip-capture part names no file, or where the lane is standing", () => {
    expect(hostedRefusalOf(laneOf("none", { part: PART, capture: {} }))).toMatch(/targets\/sip-capture\/lab\.toml: .*file/s)
    expect(hostedRefusalOf(laneOf("none", { part: PART, capture: CAPTURE, lifecycle: "standing" }))).toContain(
      `the base captures only a runner it stands: a standing lane names no ${CAPTURE_PART} part`
    )
  })

  it("is refused where its sip-capture part would capture a runner listening on an unspecified ingress", () => {
    for (const ingress of ["0.0.0.0:5160", "[::]:5160", "[0:0::0]:5160"]) {
      expect(hostedRefusalOf(laneOf("none", { part: PART, capture: CAPTURE, ingress })), ingress).toContain(
        `its ingress ${ingress} is unspecified: the runner captures only on a specific address`
      )
      expect(hostedRefusalOf(laneOf("none", { part: PART, ingress })), `${ingress} without a capture`).toBeNull()
    }
    expect(hostedRefusalOf(laneOf("none", { part: PART, capture: CAPTURE, ingress: "[2001:db8::1]:5160" }))).toBeNull()
  })

  it("stands a runner writing its call records to the file the lane's cdr-file part names", () => {
    const lane = laneOf("none", { part: PART, cdr: CDR })
    expect(hostedRefusalOf(lane)).toBeNull()
    expect(runnerEnvOf(lane, PART)["B2BUA_CDR_FILE"]).toBe(CDR.file)
  })

  it("is refused where its runner-log or runner-pid part names no file, or where the lane is standing", () => {
    expect(hostedRefusalOf(laneOf("none", { part: PART, log: {} }))).toMatch(/targets\/runner-log\/lab\.toml: .*file/s)
    expect(hostedRefusalOf(laneOf("none", { part: PART, pid: {} }))).toMatch(/targets\/runner-pid\/lab\.toml: .*file/s)
    expect(hostedRefusalOf(laneOf("none", { part: PART, log: LOG, lifecycle: "standing" }))).toContain(
      `the base sets the log file only of a runner it stands: a standing lane names no ${LOG_PART} part`
    )
    expect(hostedRefusalOf(laneOf("none", { part: PART, pid: PID, lifecycle: "standing" }))).toContain(
      `the base names the pid only of a runner it stands: a standing lane names no ${PID_PART} part`
    )
  })

  it("is refused where its cdr-file part names no file, or where the lane is standing", () => {
    expect(hostedRefusalOf(laneOf("none", { part: PART, cdr: {} }))).toMatch(/targets\/cdr-file\/lab\.toml: .*file/s)
    expect(hostedRefusalOf(laneOf("none", { part: PART, cdr: CDR, lifecycle: "standing" }))).toContain(
      `the base sets the record file only of a runner it stands: a standing lane names no ${CDR_PART} part`
    )
  })
})
