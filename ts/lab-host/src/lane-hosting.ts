/**
 * What a lane states to the orchestrator (`@sip/corpus` `LaneHosting.Lane`),
 * off its catalog view: the built-in simulated lane is the neutral lane, each
 * cell on its own on a paused clock; a hosted lane runs on the real clock,
 * exclusive unless its SIP target says otherwise, with the addresses its file
 * and its parts state, the target's ceilings, default knobs and lifecycle. Its capabilities are the catalog's, sorted.
 */
import { LaneHosting } from "@sip/corpus"
import { LaneFuzz, type LaneView } from "@sip/rig"

/** Whether `address` names a port: port 0 is the OS's to place. */
const placed = (address: string): boolean => !address.endsWith(":0")

/**
 * The addresses `lane` states it binds or drives, each once and sorted: every
 * element's two sides, the endpoints' fixed ones, the generator's of a
 * drawn call, where the rig serves or relays the backend, and those its parts state of its system
 * (`@sip/rig` `Part.addressesOf`).
 */
export const addressesOf = (lane: LaneView.Hosted): ReadonlyArray<string> => {
  const { fuzz, sip: { called, caller_addresses = [] } } = lane
  const stated = [
    ...lane.chain.elements.flatMap((element) => [element.caller_side, element.called_side]),
    ...caller_addresses,
    ...(called.kind === "fixed" ? called.addresses : []),
    ...(fuzz === undefined ? [] : LaneFuzz.addressesOf(fuzz)),
    lane.backendListen,
    ...(lane.loaded.partAddresses ?? [])
  ]
  return [...new Set(stated.filter((address): address is string => address !== undefined && placed(address)))].sort()
}

/** What `lane` states to the orchestrator. */
export const laneOf = (lane: LaneView.View): LaneHosting.Lane => {
  const capabilities = [...lane.capabilities].sort()
  if (lane.kind === "simulated") return { ...LaneHosting.NEUTRAL_LANE, capabilities }
  const sip = lane.sip
  const knobs = sip.knobs
  const defaults: LaneHosting.LaneDefaults | undefined = knobs === undefined ? undefined : {
    ...(knobs.concurrency === undefined ? {} : { concurrency: knobs.concurrency }),
    ...(knobs.batch_size === undefined ? {} : { batchSize: knobs.batch_size }),
    ...(knobs.starts_per_second === undefined ? {} : { startsPerSecond: knobs.starts_per_second })
  }
  return {
    clock: "real",
    exclusive: sip.exclusive ?? true,
    addresses: addressesOf(lane),
    ...(sip.ceilings?.cells === undefined ? {} : { cellCeiling: sip.ceilings.cells }),
    ...(sip.ceilings?.starts_per_second === undefined ? {} : { startCeiling: sip.ceilings.starts_per_second }),
    ...(defaults === undefined ? {} : { defaults }),
    sut: sip.lifecycle,
    capabilities
  }
}
