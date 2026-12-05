/**
 * A lane on a system the rig does not manage, read from its files as the
 * base reads a workspace: `lifecycle = "standing"`, its system's address and
 * the called party's fixed one, naming no `b2bua-runner` part, and a part of
 * the workspace's own that the workspace's own collector needs. The base
 * hosts it; the batch-spec asks the system for no gauge; every cell's lane
 * block states the system routes itself, with media where its chain carries
 * it; the collector is wired on it, as on any lane. A standing lane whose
 * system publishes its gauges names the part and keeps the gauges' address;
 * it is the base's runner started by hand, so every dial stays pinned.
 * The reference pack's managed lane reads byte for byte as it does on a
 * managed lane: its block pins the dial, its batch-spec names the metrics.
 */
import { NodeServices } from "@effect/platform-node"
import * as Batch from "@sip/lab-host/replay-batch"
import { CollectorPlan, LaneCatalog, type LaneView } from "@sip/rig"
import * as Effect from "effect/Effect"
import * as Result from "effect/Result"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { afterAll, describe, expect, it } from "vitest"
import { statedRunnerPartOf, wiringOf } from "../src/base-hosted-lane.ts"
import { laneBlockOf, readingOf, refusalOf } from "../src/base-lane-hosting.ts"

const PACK = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../reference-pack")

const MEDIA = { egress: "callee", planes: ["signalling", "media"] } as const

const made: Array<string> = []
afterAll(() => {
  for (const dir of made) fs.rmSync(dir, { recursive: true, force: true })
})

/** The lane file of a standing system at 127.0.0.1:5260 routing to the called party at 127.0.0.1:5262, its `[parts]` table `parts`, none where empty. */
const standingLane = (parts: string): string =>
  [
    `schema = "lane.v1"`,
    `description = "a system someone else runs"`,
    `clock = "real"`,
    `[sip]`,
    `lifecycle = "standing"`,
    `up = "start the system under test by hand"`,
    `[[target.chain]]`,
    `name = "proxy"`,
    `caller_side = "127.0.0.1:5260"`,
    `called_side = "127.0.0.1:5260"`,
    `media = true`,
    `call_id = "replaced"`,
    `[target.caller]`,
    `host = "127.0.0.1"`,
    `[target.called]`,
    `addresses = ["127.0.0.1:5262"]`,
    `[backend]`,
    `mode = "none"`,
    `[backend.http_budget]`,
    `new_call_ms = 2000`,
    `follow_up_ms = 2000`,
    `transit_ms = 1`,
    `[pacing.campaign]`,
    `concurrency = 1`,
    `starts_per_second = 1`,
    `timing_tolerance_ms = 250`,
    ...(parts === "" ? [] : [`[parts]`, parts]),
    ``
  ].join("\n")

/** A workspace holding `lane` as `lanes/foreign.toml`, the `system-log` part kind, its file and the collector needing it. */
const workspaceOf = (lane: string): string => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "standing-lane-"))
  made.push(root)
  const write = (file: string, text: string, mode = 0o644) => {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true })
    fs.writeFileSync(path.join(root, file), text, { mode })
  }
  write("lanes/foreign.toml", lane)
  write(
    "parts/system-log.schema.json",
    JSON.stringify({
      type: "object",
      "x-siprig": {},
      properties: { file: { type: "string", minLength: 1 } },
      required: ["file"],
      additionalProperties: false
    })
  )
  write("targets/system-log/foreign.toml", `file = "/var/tmp/foreign-system.log"\n`)
  write("targets/b2bua-runner/foreign.toml", `metrics = "127.0.0.1:9261"\nadmin = "127.0.0.1:9262"\n`)
  write(
    "collectors/system-log/collector.toml",
    [`schema = "collector.v1"`, `name = "system-log"`, `scope = "batch"`, `needs = ["system-log"]`, `informative = true`, `[run]`, `collect = "./run"`, ``]
      .join("\n")
  )
  write("collectors/system-log/run", "#!/bin/sh\nexit 0\n", 0o755)
  return root
}

/** The catalog of the lanes under `root` as the base reads them over the reference pack. */
const catalogOf = (root: string) =>
  Effect.runPromise(LaneCatalog.load(readingOf(PACK), LaneCatalog.dirsUnder(root)).pipe(Effect.provide(NodeServices.layer)))

/** The hosted lane `id` of the catalog under `root`. */
const hostedOf = async (root: string, id: string) => {
  const catalog = await catalogOf(root)
  const lane = LaneCatalog.hosted(catalog, id)
  if (lane === undefined) throw new Error(`no hosted lane ${id} under ${root}`)
  return { catalog, lane: lane as LaneView.Hosted }
}

/** The batch-spec the base writes for `lane`, its scratch `/w`, as text. */
const batchSpecOf = (lane: LaneView.Hosted): string =>
  JSON.stringify(Batch.batchSpec(lane, wiringOf(Result.getOrThrow(statedRunnerPartOf(lane))), "/w", undefined))

describe("a lane on a system the rig does not manage", () => {
  it("is hosted naming no runner part, asks its system for no gauge, and states every dial unpinned with its media", async () => {
    const { lane } = await hostedOf(workspaceOf(standingLane(`system-log = "foreign"`)), "foreign")
    expect(lane.sip.lifecycle).toBe("standing")
    expect(refusalOf(lane)).toBeNull()
    expect(batchSpecOf(lane)).toBe(`{"lane":"foreign","work_dir":"/w"}`)
    expect(JSON.stringify(laneBlockOf(lane, MEDIA))).toBe(
      `{"kind":"hosted","name":"foreign","ingress":"127.0.0.1:5260","egress_endpoint":"callee","routes_itself":true,"sdp":"rewrite","media":"shape"}`
    )
  })

  it("is hosted stating no part at all", async () => {
    const { lane } = await hostedOf(workspaceOf(standingLane("")), "foreign")
    expect(lane.loaded.parts.size).toBe(0)
    expect(refusalOf(lane)).toBeNull()
    expect(batchSpecOf(lane)).toBe(`{"lane":"foreign","work_dir":"/w"}`)
  })

  it("wires a collector of the workspace's own on it, through a part of the workspace's own", async () => {
    const root = workspaceOf(standingLane(`system-log = "foreign"`))
    const { catalog, lane } = await hostedOf(root, "foreign")
    const planned = CollectorPlan.batchPlanOf(catalog.rig, lane.loaded, path.join(root, "batch"), "test")
    expect(planned.map((instance) => instance.collector.name)).toContain("system-log")
  })

  it("keeps the gauges' address and pins every dial where it names a runner part, the base's runner started by hand", async () => {
    const { lane } = await hostedOf(workspaceOf(standingLane(`b2bua-runner = "foreign"`)), "foreign")
    expect(refusalOf(lane)).toBeNull()
    expect(batchSpecOf(lane)).toBe(`{"lane":"foreign","metrics":"127.0.0.1:9261","work_dir":"/w"}`)
    expect(JSON.stringify(laneBlockOf(lane, MEDIA))).toBe(
      `{"kind":"hosted","name":"foreign","ingress":"127.0.0.1:5260","egress_endpoint":"callee","sdp":"rewrite","media":"shape"}`
    )
  })

  it("leaves the reference pack's managed lane as it is: its dial pinned, its batch-spec naming its runner's metrics", async () => {
    const { lane } = await hostedOf(PACK, "reference")
    expect(lane.sip.lifecycle).toBe("managed")
    expect(refusalOf(lane)).toBeNull()
    expect(batchSpecOf(lane)).toBe(`{"lane":"reference","metrics":"127.0.0.1:9161","work_dir":"/w"}`)
    expect(JSON.stringify(laneBlockOf(lane, MEDIA))).toBe(
      `{"kind":"hosted","name":"reference","ingress":"127.0.0.1:5160","egress_endpoint":"callee"}`
    )
  })
})
