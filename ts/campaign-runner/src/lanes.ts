/**
 * What each lane of the rig's catalog (`@sip/rig` `lane-catalog.ts`) states
 * for a campaign run: the name a run gives it, why a campaign cannot run on
 * it, its pacing, its timer tolerance, its endpoint rebinding, the cells it
 * cannot place and the targets the base does not run.
 *
 * A run names a lane by its catalog id or, for an id `<prefix><short>` (the
 * pack's prefix), by `<short>`: the short form names its directories under
 * the run, the id its run row. A lane the catalog holds out for a fault of
 * its own files refuses a run that names it. A hosted lane's cell binds every endpoint at
 * port 0 on the host of its target's end, so the cells of one batch run side
 * by side, but where the lane fixes its called addresses, which it runs one
 * cell at a time (`@sip/rig` `Lane.FIXED_CONCURRENCY`) unless it states a
 * `[correlation]`: then its cells share those addresses on the batch's one
 * multiplexer, side by side. A simulated lane laying out its cells' fabric
 * places their endpoints as a hosted lane does, each cell on a fabric of its
 * own, so its fixed called addresses hold no cell back.
 */
import { Capability, LaneCatalog, LaneView } from "@sip/rig"
import * as Results from "@sip/store/campaign-results"
import * as Arr from "effect/Array"
import { isIPv6 } from "node:net"
import type { Cell, Lane } from "./cell.js"
import type { Pacing } from "./schedule.js"

/** The short form of a lane id: the id without the pack's `prefix`. */
export const shortOf = (prefix: string, id: string): Lane => (id.startsWith(prefix) ? id.slice(prefix.length) : id)

/** The catalog id `name` means: itself where the catalog holds it, else `<prefix><name>`. */
export const resolve = (prefix: string, catalog: LaneCatalog.Catalog, name: string): string =>
  LaneCatalog.find(catalog, name) !== undefined ? name : `${prefix}${name}`

/** The lane `name` (an id or a short form) is, in its short form. */
export const laneNamed = (prefix: string, catalog: LaneCatalog.Catalog, name: string): Lane =>
  shortOf(prefix, resolve(prefix, catalog, name))

/** Every lane of the catalog in its short form, in the catalog's order. */
export const lanesOf = (prefix: string, catalog: LaneCatalog.Catalog): ReadonlyArray<Lane> =>
  catalog.lanes.map((lane) => shortOf(prefix, lane.id))

/** The refusal of the first of `named` (ids or short forms) the catalog holds out (`@sip/rig` `LaneCatalog.unloaded`), `undefined` where it holds out none of them. */
const unloadedAmong = (prefix: string, catalog: LaneCatalog.Catalog, named: ReadonlyArray<string>): string | undefined =>
  named
    .map((name) => LaneCatalog.unloadedRefusal(catalog, name) ?? LaneCatalog.unloadedRefusal(catalog, `${prefix}${name}`))
    .find((said) => said !== undefined)

/** A comma-separated list of lanes (ids or short forms) → the catalog's lanes, or why not: a lane it holds out, refused as it is, among them. */
export const lanesIn = (
  prefix: string,
  text: string,
  catalog: LaneCatalog.Catalog
): Arr.NonEmptyReadonlyArray<Lane> | string => {
  const known = lanesOf(prefix, catalog)
  const stated = text.split(",").map((s) => s.trim()).filter((s) => s !== "")
  const unloaded = unloadedAmong(prefix, catalog, stated)
  if (unloaded !== undefined) return unloaded
  const named = stated.map((s) => laneNamed(prefix, catalog, s))
  const unknown = named.filter((s) => !known.includes(s))
  if (unknown.length > 0) return `unknown lane(s) ${unknown.join(", ")}; lanes: ${known.join(", ")}`
  return Arr.isReadonlyArrayNonEmpty(named) ? named : "no lane named"
}

/** The catalog lane `lane` runs on. */
export const catalogLane = <L extends LaneView.View>(prefix: string, catalog: LaneCatalog.Catalog<L>, lane: Lane): L | undefined =>
  LaneCatalog.find(catalog, resolve(prefix, catalog, lane))

/** Why a campaign cannot run on `found`, or `undefined`: it lacks one of the capabilities `needs` names. */
export const refusalOf = (needs: ReadonlyArray<string>, found: LaneView.View): string | undefined => {
  const fit = Capability.fit(found.id, found.capabilities, needs, "a functional campaign", false)
  return fit._tag === "refused" ? fit.line : undefined
}

/** The campaign pacing and timer tolerance a SIP target takes where it states none. */
export const DEFAULT_CAMPAIGN = { concurrency: 50, starts_per_second: 10, timing_tolerance_ms: 20 } as const

/** The simulated lane's: one process per cell, four at once, its timers 10 ms of virtual time after the backend's answer. */
const SIMULATED_PACING: Pacing = { concurrency: 4 }
const SIMULATED_TOLERANCE_MS = 20

const campaignOf = (found: LaneView.Hosted) => found.sip.campaign ?? DEFAULT_CAMPAIGN

/**
 * Where `found` binds its endpoints: a hosted lane's SIP target, a simulated
 * lane's fabric where it lays one out; none on a simulated lane binding them
 * at their document's addresses.
 */
const placementOf = (found: LaneView.View): LaneView.Fabric | undefined => (found.kind === "simulated" ? found.fabric : found.sip)

/**
 * How far a timer-anchored dwell may land from the document's value (ms): the
 * SIP target's `campaign.timing_tolerance_ms`, just above the deviation
 * measured on its SUT; a simulated lane's own where it states a campaign pace.
 */
export const timingToleranceOf = (found: LaneView.View): number =>
  found.kind === "simulated"
    ? found.campaign?.timing_tolerance_ms ?? SIMULATED_TOLERANCE_MS
    : campaignOf(found).timing_tolerance_ms

/** The socket address of a port the OS places on `host`. */
const anyPortOf = (host: string): string => `${isIPv6(host) ? `[${host}]` : host}:0`

/** The endpoints of `cell` at the chain's caller end, in the document's order. */
const callersOf = ({ called, endpoints }: Pick<Cell, "endpoints" | "called">): ReadonlyArray<string> => endpoints.filter((id) => !called.includes(id))

/**
 * The endpoint rebinding of a cell's run-spec on `found`: the document's own
 * on a simulated lane laying out no fabric; elsewhere each endpoint at the
 * chain's caller end at port 0 on its `caller_host`, or the n-th at the n-th
 * of its fixed addresses where it is over TCP or TLS, and each called endpoint
 * at port 0 on the called end's host, or the n-th at the n-th of its fixed
 * addresses (on a simulated fabric, port 0 is placed by the replay).
 */
export const endpointAddresses = (
  found: LaneView.View,
  cell: Pick<Cell, "endpoints" | "called">
): Readonly<Record<string, string>> => {
  const placement = placementOf(found)
  if (placement === undefined) return {}
  const { caller_addresses, caller_host, called } = placement
  const callers = callersOf(cell)
  const calledAt = (n: number) => (called.kind === "host" ? anyPortOf(called.host) : called.addresses[n])
  return Object.fromEntries(cell.endpoints.map((id) => {
    const n = cell.called.indexOf(id)
    return [id, (n < 0 ? caller_addresses?.[callers.indexOf(id)] : calledAt(n)) ?? anyPortOf(caller_host)]
  }))
}

/**
 * Why `cell` is not runnable on `found`, or `undefined`: the case dials an
 * endpoint that placed a call before, which binds at the caller end, on a port
 * the OS places, where
 * the lane fixes its called addresses (so at no fixed address) or where its
 * system takes the called side at an address of its own (so the system's leg
 * to it would leave from the called side toward the caller end); or it has
 * more endpoints at an end than the lane fixes addresses there. A caller end
 * over TCP or TLS fixes its own, and the system dials it on its connection.
 */
export const unplacedOf = (found: LaneView.View, cell: Pick<Cell, "ref" | "endpoints" | "called" | "dialledCallers">): string | undefined => {
  const placement = placementOf(found)
  if (placement === undefined) return undefined
  const { caller_addresses } = placement
  const calling = callersOf(cell).length
  if (caller_addresses !== undefined && calling > caller_addresses.length) {
    return `${Results.NOT_RUNNABLE}: ${found.id} binds ${caller_addresses.length} calling endpoint(s) at fixed addresses, and the case ${cell.ref} has ${calling}`
  }
  const both = caller_addresses === undefined ? cell.dialledCallers ?? [] : []
  const calledSide = LaneView.calledSideApart(found.chain)
  if (both.length > 0 && calledSide !== undefined) {
    return `${Results.NOT_RUNNABLE}: ${found.id} takes its called side at ${calledSide}, an address of its own, and the case ${cell.ref} dials ` +
      `${both.join(", ")}, which also place(s) a call and so bind(s) at the caller end`
  }
  if (placement.called.kind === "host") return undefined
  if (both.length > 0) {
    return `${Results.NOT_RUNNABLE}: ${found.id} binds its called endpoints at fixed addresses, and the case ${cell.ref} dials ` +
      `${both.join(", ")}, which also place(s) a call and so bind(s) at the caller end`
  }
  const fixed = placement.called.addresses.length
  return cell.called.length <= fixed
    ? undefined
    : `${Results.NOT_RUNNABLE}: ${found.id} binds ${fixed} called endpoint(s) at fixed addresses, and the case ${cell.ref} dials ${cell.called.length}`
}

/** Why the base cannot run `found`'s target, or `undefined`: a chain of several elements, which the rig does not join across. */
export const unbuiltOf = (found: LaneView.View): string | undefined => {
  const elements = found.chain.elements
  return elements.length === 1
    ? undefined
    : `${found.id}: its target is a chain of ${elements.length} elements (${elements.map((e) => e.name).join(", ")}): ` +
      "the rig runs a chain of one; joining a call's legs across several elements is not built"
}

/**
 * How fast `found` runs its cells: a simulated lane one process per cell, at
 * its campaign pace where it states one, a hosted one at its SIP target's.
 */
export const pacingOf = (found: LaneView.View): Pacing => {
  const campaign = found.kind === "simulated" ? found.campaign : campaignOf(found)
  if (campaign === undefined) return SIMULATED_PACING
  const { concurrency, starts_per_second } = campaign
  return starts_per_second > 0 ? { concurrency, startIntervalMs: 1000 / starts_per_second } : { concurrency }
}
