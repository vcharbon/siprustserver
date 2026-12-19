/**
 * A run's lanes under the pack's id prefix: a lane named by its id or its
 * short form, a list of them read or refused, the campaign it takes them from,
 * the simulated lane's pacing and endpoints, and a declared one's on its fabric.
 */
import { LaneCatalog, LaneView } from "@sip/rig"
import { describe, expect, it } from "vitest"
import { campaignRunOf } from "../src/campaign-run.js"
import {
  catalogLane,
  endpointAddresses,
  everyLane,
  laneNamed,
  lanesIn,
  lanesOf,
  pacingOf,
  refusalOf,
  resolve,
  timingToleranceOf,
  unbuiltOf,
  unplacedOf
} from "../src/lanes.js"

const PREFIX = "pack-"
const SIM = LaneView.simulatedBuiltIn("pack-sim", {})
const OWN = LaneView.simulatedBuiltIn("lab", {})
const CATALOG = { lanes: [SIM, OWN], unloaded: [] } as unknown as LaneCatalog.Catalog

/** {@link CATALOG} holding out the lane `pack-dark`, whose part refers to a variable left unset. */
const HOLDING_OUT = {
  ...CATALOG,
  unloaded: [{ id: "pack-dark", file: "/rig/lanes/pack-dark.toml", refusal: { message: "/rig/targets/store/a.toml: address: ${PORT} is unset or empty" } }]
} as unknown as LaneCatalog.Catalog

describe("a run's lanes under the pack's prefix", () => {
  it("name a prefixed id by its short form and an id the catalog holds as itself", () => {
    expect(lanesOf(PREFIX, CATALOG)).toEqual(["sim", "lab"])
    expect([resolve(PREFIX, CATALOG, "sim"), resolve(PREFIX, CATALOG, "pack-sim"), resolve(PREFIX, CATALOG, "lab")])
      .toEqual(["pack-sim", "pack-sim", "lab"])
    expect(laneNamed(PREFIX, CATALOG, "pack-sim")).toBe("sim")
    expect(catalogLane(PREFIX, CATALOG, "sim")?.id).toBe("pack-sim")
  })

  it("read a list of lanes, refusing one the catalog does not hold with the lanes it does", () => {
    expect(lanesIn(PREFIX, "sim, lab", CATALOG)).toEqual(["sim", "lab"])
    expect(lanesIn(PREFIX, "sim,other", CATALOG)).toBe("unknown lane(s) other; lanes: sim, lab")
    expect(lanesIn(PREFIX, " , ", CATALOG)).toBe("no lane named")
  })

  it("refuse a lane the catalog holds out where a run names it, or names none, and take the others", () => {
    const said = "/rig/targets/store/a.toml: address: ${PORT} is unset or empty"
    expect(lanesIn(PREFIX, "sim, lab", HOLDING_OUT)).toEqual(["sim", "lab"])
    expect(lanesIn(PREFIX, "sim, dark", HOLDING_OUT)).toBe(said)
    expect(lanesIn(PREFIX, "pack-dark", HOLDING_OUT)).toBe(said)
    expect(everyLane(PREFIX, CATALOG)).toEqual(["sim", "lab"])
    expect(everyLane(PREFIX, HOLDING_OUT)).toBe(`${said}: a run naming no lane asks for every lane`)
  })

  it("refuse a campaign on a lane lacking a capability the pack's campaign needs", () => {
    expect(refusalOf(["no-such-capability"], SIM)).toContain("no-such-capability")
    expect(refusalOf([], SIM)).toBeUndefined()
  })

  it("run the simulated lane's cells four at once on the document's own endpoints", () => {
    expect(pacingOf(SIM)).toEqual({ concurrency: 4 })
    expect(timingToleranceOf(SIM)).toBe(20)
    expect(endpointAddresses(SIM, { endpoints: ["alice"], called: [] })).toEqual({})
  })
})

describe("a declared simulated lane laying out its fabric", () => {
  const FAKE: LaneView.Simulated = {
    ...LaneView.simulatedBuiltIn("pack-fake", {}),
    declared: true,
    fabric: { ingress: "192.0.2.10:5060", caller_host: "192.0.2.1", called: { kind: "fixed", addresses: ["192.0.2.3:5062"] } },
    campaign: { concurrency: 8, starts_per_second: 0, timing_tolerance_ms: 30 }
  }

  it("runs its cells at its campaign pace and tolerance", () => {
    expect(pacingOf(FAKE)).toEqual({ concurrency: 8 })
    expect(timingToleranceOf(FAKE)).toBe(30)
  })

  it("places its endpoints on its fabric as a hosted lane does, its fixed called addresses no bar to cells at once", () => {
    const cell = { ref: "cases/c", endpoints: ["alice", "bob"], called: ["bob"] }
    expect(endpointAddresses(FAKE, cell)).toEqual({ alice: "192.0.2.1:0", bob: "192.0.2.3:5062" })
    expect(unplacedOf(FAKE, cell)).toBeUndefined()
    expect(unplacedOf(FAKE, { ...cell, called: ["bob", "carol"] })).toContain("binds 1 called endpoint(s) at fixed addresses")
  })
})

/** A hosted lane whose target is `elements`, its caller endpoints on 192.0.2.1, its called end `called`. */
const hostedOn = (called: LaneView.CalledEnd, elements = LaneView.IN_PROCESS.elements): LaneView.Hosted => ({
  ...LaneView.simulatedBuiltIn("pack-edge", {}),
  kind: "hosted",
  file: "/lanes/edge.toml",
  backendMode: "none",
  backendListen: undefined,
  chain: { elements, media: false },
  sip: {
    name: "pack-edge",
    file: "/lanes/edge.toml",
    description: "a system at its own address",
    lifecycle: "managed",
    ingress: "192.0.2.10:5060",
    caller_host: "192.0.2.1",
    called,
    http_budget: { new_call_ms: 1000, follow_up_ms: 1000, transit_ms: 1 }
  }
})

describe("a hosted lane's endpoints", () => {
  const FIXED = hostedOn({ kind: "fixed", addresses: ["192.0.2.3:5062", "192.0.2.4:5062"] })
  const cell = { ref: "cases/c", endpoints: ["alice", "bob", "carol"], called: ["carol", "bob"] }

  it("bind the caller's end on the caller host and the called one on the called host, each at a port the OS places", () => {
    expect(endpointAddresses(hostedOn({ kind: "host", host: "192.0.2.2" }), cell)).toEqual({
      alice: "192.0.2.1:0",
      bob: "192.0.2.2:0",
      carol: "192.0.2.2:0"
    })
  })

  it("bind the n-th called endpoint at the lane's n-th fixed address", () => {
    expect(endpointAddresses(FIXED, cell)).toEqual({ alice: "192.0.2.1:0", carol: "192.0.2.3:5062", bob: "192.0.2.4:5062" })
    expect(unplacedOf(FIXED, cell)).toBeUndefined()
  })

  it("leave a cell dialling more endpoints than the lane fixes addresses for not runnable there", () => {
    const one = hostedOn({ kind: "fixed", addresses: ["192.0.2.3:5062"] })
    expect(unplacedOf(one, cell)).toBe(
      "not-runnable: pack-edge binds 1 called endpoint(s) at fixed addresses, and the case cases/c dials 2"
    )
    expect(unplacedOf(hostedOn({ kind: "host", host: "192.0.2.2" }), cell)).toBeUndefined()
    expect(unplacedOf(SIM, cell)).toBeUndefined()
  })

  it("leave a cell dialling an endpoint that also places a call not runnable where the lane fixes its called addresses", () => {
    const transferring = { ref: "cases/t", endpoints: ["alice", "bob", "carol"], called: ["carol"], dialledCallers: ["bob"] }
    expect(endpointAddresses(FIXED, transferring).bob).toBe("192.0.2.1:0")
    expect(unplacedOf(FIXED, transferring)).toBe(
      "not-runnable: pack-edge binds its called endpoints at fixed addresses, and the case cases/t dials bob, " +
        "which also place(s) a call and so bind(s) at the caller end"
    )
    expect(unplacedOf(hostedOn({ kind: "host", host: "192.0.2.2" }), transferring)).toBeUndefined()
    expect(unplacedOf(SIM, transferring)).toBeUndefined()
  })

  it("leave a cell dialling an endpoint that also places a call not runnable where the system takes the called side apart", () => {
    const transferring = { ref: "cases/t", endpoints: ["alice", "bob", "carol"], called: ["carol"], dialledCallers: ["bob"] }
    const element = { name: "b2bua", caller_side: "192.0.2.10:5060", called_side: "192.0.2.20:5060", media: false, call_id: "replaced" } as const
    const twoSided = hostedOn({ kind: "host", host: "192.0.2.2" }, [element])
    expect(unplacedOf(twoSided, transferring)).toBe(
      "not-runnable: pack-edge takes its called side at 192.0.2.20:5060, an address of its own, and the case cases/t dials bob, " +
        "which also place(s) a call and so bind(s) at the caller end"
    )
    expect(unplacedOf(twoSided, cell)).toBeUndefined()
  })
})

describe("a lane's target", () => {
  it("runs as a chain of one element, a chain of several refused as not built", () => {
    const proxy = { name: "proxy", caller_side: "192.0.2.11:5060", called_side: "192.0.2.11:5060", media: true, call_id: "kept" } as const
    expect(unbuiltOf(hostedOn({ kind: "host", host: "192.0.2.2" }))).toBeUndefined()
    expect(unbuiltOf(SIM)).toBeUndefined()
    expect(unbuiltOf(hostedOn({ kind: "host", host: "192.0.2.2" }, [LaneView.IN_PROCESS.elements[0], proxy]))).toBe(
      "pack-edge: its target is a chain of 2 elements (in-process, proxy): the rig runs a chain of one; " +
        "joining a call's legs across several elements is not built"
    )
  })
})

describe("a run's campaign", () => {
  const campaign = { name: "c", title: null, cases: ["**/*.ts"], lanes: ["sim"], allow: ["slow"], setup: [], coverage: false }

  it("takes its lanes under the pack's prefix, its tags beside --allow's, and its coverage", () => {
    expect(campaignRunOf(PREFIX, campaign, "slow,wip", CATALOG)).toEqual({
      name: "c",
      cases: ["**/*.ts"],
      lanes: ["sim"],
      allow: ["slow", "wip"],
      coverage: false,
      setup: []
    })
  })

  it("is refused for a lane it names that the catalog does not hold, or a campaign not chosen", () => {
    expect(campaignRunOf(PREFIX, { ...campaign, lanes: ["gone"] }, undefined, CATALOG))
      .toBe("campaign c: unknown lane(s) gone; lanes: sim, lab")
    expect(campaignRunOf(PREFIX, "no campaign x", undefined, CATALOG)).toBe("no campaign x")
  })
})
