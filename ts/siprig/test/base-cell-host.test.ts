/**
 * The base's cell host and lanes on the corpus route (`base-cell-host.ts`,
 * `base-corpus-lanes.ts`) over a pack of two standing lanes: one binding its
 * called parties at a port the OS places and stating the headers it judges,
 * one binding its one called party at a fixed address. A case is placed on a
 * lane as the campaign places it, a failed cell is restated as passed only
 * where its verdict names failures, its lane states every one and no RFC
 * charge stands, and a lane
 * fixing its called addresses takes one replayed cell at a time.
 */
import { NodeServices } from "@effect/platform-node"
import type { Bundle, Campaign, Pivot } from "@sip/contracts"
import type { Reclassifier } from "@sip/pipeline"
import { LaneCatalog, type Preparer, type RigPath } from "@sip/rig"
import * as Pack from "@sip/rig/pack"
import * as Effect from "effect/Effect"
import * as Exit from "effect/Exit"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import { catalogOf } from "../src/base-campaign.ts"
import { BaseCellHost } from "../src/base-cell-host.ts"
import { replayLaneOf } from "../src/base-corpus-lanes.ts"
import { BasePreparations } from "../src/base-preparations.ts"
import { tree } from "./kit-harness.ts"

const made: Array<string> = []
afterAll(() => {
  for (const dir of made) fs.rmSync(dir, { recursive: true, force: true })
})

/** A tree of `files`, removed after the suite. */
const dir = (files: Readonly<Record<string, string>>): string => {
  const root = tree(files)
  made.push(root)
  return root
}

/** A lane file of a standing system at `ingress`, its called end `called`, `concurrency` cells at once in a campaign, `more` after it. */
const lane = (ingress: string, called: string, concurrency: number, more = ""): string =>
  [
    `schema = "lane.v1"`,
    `clock = "real"`,
    `[sip]`,
    `lifecycle = "standing"`,
    `up = "start the system by hand"`,
    `[[target.chain]]`,
    `name = "proxy"`,
    `caller_side = "${ingress}"`,
    `called_side = "${ingress}"`,
    `media = false`,
    `call_id = "replaced"`,
    `[target.caller]`,
    `host = "192.0.2.1"`,
    `[target.called]`,
    called,
    `[backend]`,
    `mode = "none"`,
    `[backend.http_budget]`,
    `new_call_ms = 2000`,
    `follow_up_ms = 2000`,
    `transit_ms = 1`,
    `[pacing.campaign]`,
    `concurrency = ${concurrency}`,
    `starts_per_second = 50`,
    `timing_tolerance_ms = 250`,
    more,
    ``
  ].join("\n")

const JUDGING = `[differences]\njudged_headers = ["From", "To", "Call-ID", "CSeq"]\nunjudged = "a header the system does not process"\n`

const MANIFEST = [
  `schema = "pack.v1"`,
  `name = "cell-host-fixture"`,
  `title = "a pack with lanes of its own"`,
  `wrapper = "riglanes"`,
  `[modules]`,
  `lanes = "./lanes"`,
  ``
].join("\n")

const PACK = dir({
  "pack.toml": MANIFEST,
  "lanes/judging.toml": lane("192.0.2.10:5060", `host = "192.0.2.2"`, 4, JUDGING),
  "lanes/fixed.toml": lane("192.0.2.11:5060", `addresses = ["192.0.2.3:5062"]`, 1)
})

/** The fixture pack's lanes, each naming no delta list. */
const lanes = await Effect.runPromise(
  Effect.gen(function*() {
    const manifest = yield* Effect.fromResult(Pack.parse(path.join(PACK, Pack.FILE), MANIFEST))
    return { catalog: yield* catalogOf(PACK, manifest, undefined), deltas: new Map() }
  }).pipe(Effect.provide(NodeServices.layer))
)

/** A document whose one call, placed from `ep0`, dials each of `called` in turn. */
const dialling = (called: ReadonlyArray<string>): Pivot.PivotV3 => {
  const parties = ["ep0", ...called]
  return {
    actors: parties.map((endpoint, at) => ({ id: `p${at}`, endpoint })),
    legs: parties.map((_, at) => ({ id: `L${at}`, actor: `p${at}` })),
    endpoints: parties.map((id) => ({ id })),
    calls: [{ caller_leg: "L0", attempts: called.map((_, at) => ({ leg: `L${at + 1}` })) }]
  } as unknown as Pivot.PivotV3
}

/** The replay cell of case `c` on `laneId`. */
const cellOn = (laneId: string): Campaign.PivotReplayCell => ({ kind: "pivot-replay", case: "/cut/cases/c", lane: laneId })

/** A header check on `header` that does not hold, at step s3. */
const headerFailure = (header: string) => ({ failure: "check-failed", op: "eq", field: `header(${header})`, site: "s3", expected: "a", observed: "b" })

/** The failed outcome of case `c` on `laneId`, its verdict failing with `failures`, its cell directory `at`. */
const failedOn = (laneId: string, failures: ReadonlyArray<Record<string, unknown>>, at: string): Reclassifier.RunOutcome => ({
  caseId: "c",
  lane: laneId,
  verdict: { case: "c", lane: laneId, status: "failed", failures } as unknown as Bundle.RunVerdict,
  dir: at,
  passed: false
})

const reclassified = (outcome: Reclassifier.RunOutcome) =>
  Effect.runPromise(BaseCellHost.reclassifiedOf(lanes, outcome).pipe(Effect.provide(NodeServices.layer)))

describe("the base's cell host on the corpus route", () => {
  it("places a case on a lane as the campaign does: the b-leg at the first endpoint dialled, the overlay binding it", async () => {
    const block = await Effect.runPromise(BaseCellHost.blockOf(lanes, cellOn("judging"), dialling(["ep1"])))
    expect(block).toMatchObject({ kind: "hosted", name: "judging", egress_endpoint: "ep1" })
    expect(BaseCellHost.overlayOf(LaneCatalog.find(lanes.catalog, "fixed")!, dialling(["ep1"]))).toEqual({
      timing_tolerance_ms: 250,
      endpoint_addresses: { ep0: "192.0.2.1:0", ep1: "192.0.2.3:5062" }
    })
  })

  it("refuses a case dialling more parties than the lane fixes addresses for, naming why", async () => {
    const exit = await Effect.runPromiseExit(BaseCellHost.blockOf(lanes, cellOn("fixed"), dialling(["ep1", "ep2"])))
    expect(exit).toEqual(Exit.fail(expect.objectContaining({
      _tag: "Driver.LaneNotRunnable",
      lane: "fixed",
      reason: "not-runnable: fixed binds 1 called endpoint(s) at fixed addresses, and the case c dials 2"
    })))
  })

  it("restates a failed cell as passed where its lane states every failure, naming the difference", async () => {
    expect(await reclassified(failedOn("judging", [headerFailure("Supported")], dir({})))).toEqual({
      passed: true,
      reason: "restated: every failure is a difference the lane states: unjudged-header"
    })
  })

  it("leaves a failed cell failed where one failure is not stated, where an RFC charge stands, or where the lane states nothing", async () => {
    const unstated = { failure: "unmatched-datagram", step: "s5", leg: "A" }
    expect(await reclassified(failedOn("judging", [headerFailure("Supported"), unstated], dir({})))).toEqual({ passed: false })
    const charged = dir({
      "rfc.json": JSON.stringify({
        status: "audited",
        findings: [{ rule: "cseq-in-dialog-order", lane: "192.0.2.10:5060", detail: "out of order", advisory: false, gating: true }]
      })
    })
    expect(await reclassified(failedOn("judging", [headerFailure("Supported")], charged))).toEqual({ passed: false })
    expect(await reclassified(failedOn("fixed", [headerFailure("Supported")], dir({})))).toEqual({ passed: false })
  })

  it("leaves a failed cell failed where its verdict names no failure, though its lane states differences", async () => {
    expect(await reclassified(failedOn("judging", [], dir({})))).toEqual({ passed: false })
  })

  it("gives scripted-routing to the lanes whose wired preparer routes, and to no other lane", () => {
    const routing = { name: "config", manifest: { routes: true } } as unknown as RigPath.Defined<Preparer.Preparer>
    const routed = BasePreparations.routedOf(lanes.catalog, new Map([["fixed", routing]]))
    expect(LaneCatalog.find(routed, "fixed")!.capabilities.has("scripted-routing")).toBe(true)
    expect(LaneCatalog.find(routed, "judging")).toBe(LaneCatalog.find(lanes.catalog, "judging"))
  })

  it("takes one replayed cell at a time on a lane fixing its called addresses, any other lane as deployed", () => {
    const deployed = { cellCeiling: 4 } as Parameters<typeof replayLaneOf>[1]
    expect(replayLaneOf(LaneCatalog.find(lanes.catalog, "fixed"), deployed).cellCeiling).toBe(1)
    expect(replayLaneOf(LaneCatalog.find(lanes.catalog, "judging"), deployed)).toBe(deployed)
    expect(replayLaneOf(undefined, deployed)).toBe(deployed)
  })
})
