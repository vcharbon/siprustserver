/**
 * A cell's replay over a fixture pack's lane hosting: its run-spec names the
 * cell's document, its bundle and the pack's lane block toward the routing
 * backend, the run's partial overlay of the cell merged into its run overlay,
 * a partial overlay that is none failing the lane's replay; its batch's cells are judged once the pack wrote its additions into
 * each bundle, each handed to the run as it lands, in order, and every one an
 * error where the batch's end did not run.
 */
import { NodeServices } from "@effect/platform-node"
import type * as LaneBatch from "@sip/corpus/replay/lane-batch"
import { LaneView } from "@sip/rig"
import * as Effect from "effect/Effect"
import type * as Exit from "effect/Exit"
import type * as FileSystem from "effect/FileSystem"
import * as Result from "effect/Result"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import type { Cell, CellResult } from "../src/cell.js"
import { type Context, type Ended, judgeAll, type LaneHosting, type Placed, replayLane, runSpecOf } from "../src/replay.js"
import type { PhaseFailed } from "../src/run.js"

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "runner-replay-"))
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }))

const SIM = LaneView.simulatedBuiltIn("sim", {})

/** A real lane's one element, on one socket for both sides. */
const B2BUA = { name: "b2bua", caller_side: "192.0.2.10:5060", called_side: "192.0.2.10:5060", media: false, call_id: "replaced" } as const

const cell = (id: string): Cell => ({
  id,
  ref: `cases/${id}`,
  subcase: "s",
  retries: 0,
  source: { file: `cases/${id}.ts`, text: "" },
  checked: [],
  locks: [],
  needs: [],
  tags: [],
  alone: false,
  heal: { healMs: 0, healRealClockOnSimulatedMs: 0 },
  dir: `/cells/${id}`,
  endpoints: ["alice", "bob"],
  called: ["bob"],
  planes: ["signalling"],
  egress: "bob"
})

/** A pack whose lane block names the lane, the backend and the cell, and which writes an `ok` verdict into a bundle once its lane ended. */
const HOSTING = {
  laneBlock: (found: LaneView.View, routing: string, c: Cell) => ({ pack_lane: found.id, backend: routing, for: c.id }),
  bundled: (_c: Cell, bundle: string) =>
    Effect.sync(() => {
      fs.mkdirSync(bundle, { recursive: true })
      fs.writeFileSync(path.join(bundle, "verdict.json"), JSON.stringify({ status: "ok" }))
    })
}

const PACK = { typer: () => Effect.succeed([]) }

/** A batch of the simulated lane that ended with `value`, its end judged where `judged`. */
const batchOf = (value: ReadonlyArray<Ended>, judged: boolean): LaneBatch.Ended<ReadonlyArray<Ended>> => ({
  value,
  dirty: undefined,
  gates: [],
  sutDied: undefined,
  deadHost: undefined,
  judged,
  contexts: undefined,
  interrupted: 0,
  hosted: false,
  collected: [],
  leftChanged: []
})

const AT = new Date("2026-11-12T10:00:00Z")

/** The cells `a` and `b` placed in bundles of their own under a fresh directory named `under`. */
const placedUnder = (under: string): ReadonlyArray<Placed> =>
  ["a", "b"].map((id) => ({ cell: cell(id), spec: `${under}/${id}.json`, bundle: path.join(dir, under, id), locks: [] }))

/** The results `judgeAll` lands of `placed` ended as `ended` on `found`, in the order they landed. */
const landedOf = async (
  placed: ReadonlyArray<Placed>,
  ended: LaneBatch.Ended<ReadonlyArray<Ended>>,
  found: Pick<LaneView.View, "chain"> = SIM
) => {
  const landed: Array<{ readonly result: CellResult; readonly startedAt: Date }> = []
  const context = { landed: (result: CellResult, startedAt: Date) => Effect.sync(() => void landed.push({ result, startedAt })) }
  await Effect.runPromise(judgeAll(PACK, HOSTING, "sim", found, placed, ended, context).pipe(Effect.provide(NodeServices.layer)))
  return landed
}

describe("a cell's run-spec", () => {
  it("names its document and bundle, and the pack's lane block toward the routing backend", () => {
    expect(runSpecOf(HOSTING, SIM, "127.0.0.1:9000", cell("a"), "/bundles/a")).toMatchObject({
      case: "/cells/a",
      out_dir: "/bundles/a",
      lane: { pack_lane: "sim", backend: "127.0.0.1:9000", for: "a" }
    })
    expect(runSpecOf(HOSTING, SIM, "127.0.0.1:9000", cell("a"), "/bundles/a").run).not.toHaveProperty("endpoint_addresses")
  })

  it("binds a hosted lane's caller endpoint at a port the OS places and its called one at the lane's fixed address", () => {
    expect(runSpecOf(HOSTING, hostedOn(), "127.0.0.1:9000", cell("a"), "/bundles/a").run).toEqual({
      timing_tolerance_ms: 250,
      endpoint_addresses: { alice: "192.0.2.1:0", bob: "192.0.2.3:5062" }
    })
  })

  it("states the run's partial overlay of the cell merged over what it compiles of the lane", () => {
    const partial = { call_headers: { c1: { "X-Example": "first" } }, endpoint_addresses: { bob: "192.0.2.4:5062" } }
    expect(runSpecOf(HOSTING, hostedOn(), "127.0.0.1:9000", cell("a"), "/bundles/a", partial).run).toEqual({
      timing_tolerance_ms: 250,
      endpoint_addresses: { alice: "192.0.2.1:0", bob: "192.0.2.4:5062" },
      call_headers: { c1: { "X-Example": "first" } }
    })
  })
})

/** A hosted lane `edge` whose target is `elements`, its caller endpoints on 192.0.2.1, its one called endpoint at 192.0.2.3:5062. */
function hostedOn(elements: LaneView.Chain["elements"] = [B2BUA]): LaneView.Hosted {
  return {
    ...SIM,
    id: "edge",
    kind: "hosted",
    file: "/lanes/edge.toml",
    backendMode: "none",
    backendListen: undefined,
    chain: { elements, media: false },
    sip: {
      name: "edge",
      file: "/lanes/edge.toml",
      description: "a system at its own address",
      lifecycle: "managed",
      ingress: "192.0.2.10:5060",
      caller_host: "192.0.2.1",
      called: { kind: "fixed", addresses: ["192.0.2.3:5062"] },
      http_budget: { new_call_ms: 1000, follow_up_ms: 1000, transit_ms: 1 },
      campaign: { concurrency: 1, starts_per_second: 1, timing_tolerance_ms: 250 }
    }
  }
}

describe("a lane's replay", () => {
  it("fails before the replay tool is made ready where the lane's target is a chain of several elements", async () => {
    const proxy = { name: "proxy", caller_side: "192.0.2.11:5060", called_side: "192.0.2.11:5060", media: true, call_id: "kept" } as const
    const lane = hostedOn([B2BUA, proxy])
    const hosting = { prefix: "", needs: [], ready: Effect.die("the replay tool is made ready") } as unknown as LaneHosting<Cell, LaneView.View, never>
    const context = { catalog: { lanes: [lane] }, quick: false } as unknown as Context
    const result = await Effect.runPromise(Effect.result(replayLane(PACK as never, hosting, "edge", [cell("a")], context)) as Effect.Effect<Result.Result<unknown, PhaseFailed>>)
    expect(Result.isFailure(result) ? [result.failure.phase, result.failure.reason] : result.success).toEqual([
      "replay edge",
      "edge: its target is a chain of 2 elements (b2bua, proxy): the rig runs a chain of one; joining a call's legs across several elements is not built"
    ])
  })
})

describe("a lane's replay over the run's partial overlays", () => {
  /** A simulated lane's hosting whose replay tool is ready and whose cells' box is never sized: the run ends once its cells are placed. */
  const PLACING = {
    ...HOSTING,
    prefix: "",
    needs: [],
    ready: Effect.void,
    box: () => Effect.die("the cells are placed")
  } as unknown as LaneHosting<Cell, LaneView.View, never>

  /** The run under `under` of the cell `a` on the simulated lane, its partial overlays those under `overlays`: its failure's phase and reason, if it failed. */
  const ranUnder = async (under: string, overlays: string) => {
    const root = path.join(dir, under)
    const context = { catalog: { lanes: [SIM] }, quick: false, root, bundles: path.join(root, "bundles"), routing: "", attempt: 1, overlays } as unknown as Context
    const replayed = Effect.exit(replayLane(PACK as never, PLACING, "sim", [cell("a")], context)) as unknown as Effect.Effect<
      Exit.Exit<unknown, PhaseFailed>,
      never,
      FileSystem.FileSystem
    >
    const exit = await Effect.runPromise(replayed.pipe(Effect.provide(NodeServices.layer)))
    const failure = exit._tag === "Failure" ? exit.cause.reasons.find((reason) => reason._tag === "Fail") : undefined
    return { root, failed: failure === undefined ? undefined : [(failure.error as PhaseFailed).phase, (failure.error as PhaseFailed).reason] }
  }

  /** `overlay` written as the partial overlay of the cell `a` on the lane `sim` under a fresh directory named `under`. */
  const overlaysWith = (under: string, overlay: string) => {
    const overlays = path.join(dir, under, "sim")
    fs.mkdirSync(overlays, { recursive: true })
    fs.writeFileSync(path.join(overlays, "a.json"), overlay)
    return path.dirname(overlays)
  }

  it("writes the cell's run-spec with the partial overlay the run holds for it on the lane merged over the compiled one", async () => {
    const { root, failed } = await ranUnder("merged", overlaysWith("merged-overlays", JSON.stringify({ call_headers: { c1: { "X-Example": "first" } } })))
    expect(failed).toBeUndefined()
    const spec = JSON.parse(fs.readFileSync(path.join(root, "sim", "specs", "a.json"), "utf8"))
    expect(spec.run).toEqual({ timing_tolerance_ms: 20, call_headers: { c1: { "X-Example": "first" } } })
  })

  it("fails the lane's replay, naming the file, where the partial overlay of a cell is none, before any cell runs", async () => {
    const overlays = overlaysWith("refused-overlays", JSON.stringify({ call_header: {} }))
    const { root, failed } = await ranUnder("refused", overlays)
    expect(failed?.[0]).toBe("replay sim")
    expect(failed?.[1]).toContain(`the partial overlay ${path.join(overlays, "sim", "a.json")}: `)
    expect(fs.existsSync(path.join(root, "sim", "specs", "a.json"))).toBe(false)
  })
})

describe("a batch's cells judged", () => {
  it("read the bundle the pack wrote into once the lane ended, each landed in order with when it started", async () => {
    const landed = await landedOf(placedUnder("judged"), batchOf([
      { code: 0, summary: "ok", startedAt: AT },
      { code: 3, summary: "environment: the lane went away", startedAt: AT }
    ], true))
    expect(landed.map(({ result }) => [result.cell.id, result.status, result.verdict, result.message])).toEqual([
      ["a", "pass", "ok", ""],
      ["b", "error", "absent", "environment: the lane went away"]
    ])
    expect(landed.map(({ startedAt }) => startedAt)).toEqual([AT, AT])
  })

  it("are each an error where the batch's end did not run, a cell that would pass included", async () => {
    const landed = await landedOf(placedUnder("unjudged"), batchOf([
      { code: 0, summary: "ok", startedAt: AT },
      { code: 0, summary: "ok", startedAt: AT }
    ], false))
    expect(landed.map(({ result }) => [result.cell.id, result.status])).toEqual([["a", "error"], ["b", "error"]])
    expect(landed[0]!.result.message).toBe("not judged: the batch's end did not run: the batch's end gate wrote no end line")
  })
})

describe("the planes a judged cell exercised", () => {
  const OK = { code: 0, summary: "ok", startedAt: AT }
  /** The cells `a` asking for `planes` and `b` for signalling, placed under `under`, both ended `ok` on `found`: their landed results. */
  const asking = async (under: string, planes: Cell["planes"], found: Pick<LaneView.View, "chain"> = SIM) => {
    const placed = placedUnder(under).map((p) => (p.cell.id === "a" ? { ...p, cell: { ...p.cell, planes } } : p))
    return (await landedOf(placed, batchOf([OK, OK], true), found)).map(({ result }) => result)
  }

  it("are a pass of the rig's informative line where the case asks for its signalling alone", async () => {
    const [a] = await asking("signalling", ["signalling"])
    expect(a!.status).toBe("pass")
    expect(a!.collected).toEqual([{
      name: "planes",
      source: "rig",
      informative: true,
      detail: { expected: "signalling", seen: "signalling" },
      answer: "pass"
    }])
  })

  it("report media not exercised on a lane whose target carries none, the cell passing on its signalling", async () => {
    const [a, b] = await asking("no-media", ["signalling", "media"])
    expect([a!.status, b!.status]).toEqual(["pass", "pass"])
    expect(a!.collected).toEqual([{
      name: "planes",
      source: "rig",
      informative: true,
      detail: { expected: "signalling + media", seen: "signalling" },
      answer: "not-checkable",
      message: "media not exercised on this lane"
    }])
    expect(b!.collected?.map((line) => line.answer)).toEqual(["pass"])
  })

  const CARRYING = { chain: { elements: LaneView.IN_PROCESS.elements, media: true } }

  /** `report` written as `media.json` into the bundle of cell `a` placed under `under`. */
  const reported = (under: string, report: string) => {
    fs.mkdirSync(path.join(dir, under, "a"), { recursive: true })
    fs.writeFileSync(path.join(dir, under, "a", "media.json"), report)
  }

  it("say what a lane whose target carries media replayed of a case asking for it: the mode, the streams judged, those not played and those due after their leg ended", async () => {
    reported("replayed", JSON.stringify({
      mode: "shape",
      audio: "synthetic",
      figures: {
        streams: [{ stream: 0, played: true }, { stream: 1, played: false }],
        legs: [{ leg: "A", unplayed: [[2, "payload type 9"]], ended_before: [4] }, { leg: "B", unplayed: [], ended_before: [] }]
      },
      findings: [],
      hops: []
    }))
    const [a] = await asking("replayed", ["signalling", "media"], CARRYING)
    expect(a!.status).toBe("pass")
    expect(a!.collected).toEqual([{
      name: "planes",
      source: "rig",
      informative: true,
      detail: { expected: "signalling + media", seen: "signalling + media" },
      answer: "pass",
      message: "media replayed in shape mode, synthetic audio: 2 stream(s) judged, 1 of them never played; 1 not played, 1 due after its leg's media ended"
    }])
  })

  it("read a media report judged by audio, its playout depth and a stream unverified, as any other", async () => {
    reported("by-audio", JSON.stringify({
      mode: "shape",
      judged_by: "audio",
      playout_depth_ms: 120,
      audio: "synthetic",
      figures: { streams: [{ stream: 0, played: true, unverified: "leg B's tape dropped 1 packets past its bound" }], legs: [] },
      findings: [],
      hops: []
    }))
    const [a] = await asking("by-audio", ["signalling", "media"], CARRYING)
    expect(a!.collected?.map((line) => [line.answer, line.message])).toEqual([
      ["pass", "media replayed in shape mode, synthetic audio: 1 stream(s) judged, 0 of them never played; 0 not played, 0 due after its leg's media ended"]
    ])
  })

  it("report media not replayed on a lane whose target carries it where the bundle holds no media report, or one that does not read", async () => {
    const [absent] = await asking("unreplayed", ["signalling", "media"], CARRYING)
    reported("unread", "{\"mode\": \"shape\"}")
    const [unread] = await asking("unread", ["signalling", "media"], CARRYING)
    expect([absent!.status, unread!.status]).toEqual(["pass", "pass"])
    expect(absent!.collected?.map((line) => [line.answer, line.message, line.detail])).toEqual([
      ["not-checkable", "media not replayed: the cell's bundle holds no media.json", { expected: "signalling + media", seen: "signalling" }]
    ])
    expect(unread!.collected?.map((line) => [line.answer, line.message?.startsWith("media.json does not read: ")])).toEqual([
      ["not-checkable", true]
    ])
  })

  it("are no line of a cell no call was judged in", async () => {
    const landed = await landedOf(placedUnder("errored"), batchOf([{ code: 3, summary: "environment: gone", startedAt: AT }, OK], true))
    expect(landed.map(({ result }) => [result.status, result.collected?.length ?? 0])).toEqual([["error", 0], ["pass", 1]])
  })
})
