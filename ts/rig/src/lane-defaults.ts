/**
 * What a lane file leaves unsaid (ADR-0060 appendix §11): the plain form, a
 * system named by its address, and the default of every key a lane on the
 * real clock does not state.
 *
 * ```toml
 * system = "192.0.2.10:5060"            # or { caller_side = "…", called_side = "…" }
 * caller = "192.0.2.20"                 # the caller's host; the system's own where it is on loopback
 * called = "192.0.2.21:5060"            # or a list, the n-th called party at the n-th; a host alone: any port
 * managed = true                        # the rig starts and stops it; false where absent
 * ```
 *
 * The plain form is read as the `[target]` and `[sip]` it stands for. Its
 * media is judged by audio, which follows a system that re-originates RTP, and
 * its calls run four at once, or one at a time where nothing tells them apart
 * at a fixed called address.
 * A key the file states is never overridden.
 */
import { isIPv6 } from "node:net"

type Table = Readonly<Record<string, unknown>>

const isTable = (value: unknown): value is Table => typeof value === "object" && value !== null && !Array.isArray(value)

/** The system's budget for a backend request, read by no lane whose backend is `none`. */
const HTTP_BUDGET = { new_call_ms: 2000, follow_up_ms: 2000, transit_ms: 1 }

/** A campaign's pace: one cell at a time, the only one that tells calls apart with no `[correlation]`. */
const PACE = { concurrency: 1, starts_per_second: 5, timing_tolerance_ms: 250 }

/** `stated` over `defaults`, key by key; as it is where it is no table. */
const over = (defaults: Table, stated: unknown): unknown => (stated === undefined ? defaults : isTable(stated) ? { ...defaults, ...stated } : stated)

/** Whether `target` fixes the addresses its called parties bind. */
const fixesCalled = (target: unknown): boolean => {
  const called = isTable(target) ? target["called"] : undefined
  return isTable(called) && called["addresses"] !== undefined
}

/** A plain lane's calls at once, where each reaches its own cell. */
const SIDE_BY_SIDE = 4

/** Whether `address` names a port. */
const hasPort = (address: string): boolean => !isIPv6(address) && /:\d+$/.test(address)

/** The caller's host where the plain form states none: the loopback address `side` is at, else none. */
const callerBeside = (side: unknown): string | undefined => {
  const host = typeof side === "string" ? side.slice(0, side.lastIndexOf(":")) : ""
  return host.startsWith("127.") ? host : host === "[::1]" ? "::1" : undefined
}

/** The `[target]` the plain form's `system`, `caller` and `called` stand for. */
const targetOf = ({ system, caller, called }: Table): Table => {
  const sides = isTable(system) ? system : { caller_side: system }
  const host = caller ?? callerBeside(sides["caller_side"])
  const end = called === undefined
    ? { host }
    : typeof called === "string"
    ? hasPort(called) ? { addresses: [called] } : { host: called }
    : { addresses: called }
  return { chain: [sides], ...(host === undefined ? {} : { caller: { host }, called: end }) }
}

/** `raw` with its plain form read as the tables it stands for; as it is where it states no `system`, or a `[target]` beside it. */
const unfolded = (raw: Table): Table => {
  if (raw["system"] === undefined || raw["target"] !== undefined) return raw
  const { system: _system, caller: _caller, called: _called, managed, ...rest } = raw
  const target = targetOf(raw)
  const lifecycle = managed === undefined || managed === false ? "standing" : managed === true ? "managed" : managed
  const pacing = rest["pacing"] ?? {}
  const concurrency = fixesCalled(target) && rest["correlation"] === undefined ? PACE.concurrency : SIDE_BY_SIDE
  return {
    ...rest,
    media: over({ judged_by: "audio" }, rest["media"]),
    sip: over({ lifecycle }, rest["sip"]),
    pacing: isTable(pacing) ? { ...pacing, campaign: over({ ...PACE, concurrency }, pacing["campaign"]) } : pacing,
    target
  }
}

/** The element `stated`, each side the other's where one is stated alone. */
const elementOf = (stated: unknown): unknown => {
  if (!isTable(stated)) return stated
  const caller_side = stated["caller_side"] ?? stated["called_side"]
  const called_side = stated["called_side"] ?? stated["caller_side"]
  return { name: "system", media: true, call_id: "replaced", ...stated, ...(caller_side === undefined ? {} : { caller_side, called_side }) }
}

/**
 * The campaign pace of a lane fixing its called addresses with nothing to
 * tell its cells apart there, or of any other stating some of it; none where
 * it states none, which takes the run's own.
 */
const pacingOf = (raw: Table, target: unknown): unknown => {
  const pacing = raw["pacing"] ?? {}
  if (!isTable(pacing)) return pacing
  const oneAtATime = fixesCalled(target) && raw["correlation"] === undefined
  return pacing["campaign"] === undefined && !oneAtATime ? raw["pacing"] : { ...pacing, campaign: over(PACE, pacing["campaign"]) }
}

/** The lane file's TOML value `stated` with every default filled in. */
export const filled = (stated: unknown): unknown => {
  if (!isTable(stated)) return stated
  const raw = unfolded(stated)
  const lane = { schema: "lane.v1", clock: "real", ...raw }
  if (lane.clock !== "real") return lane
  const target = isTable(raw["target"]) && Array.isArray(raw["target"]["chain"])
    ? { ...raw["target"], chain: raw["target"]["chain"].map(elementOf) }
    : raw["target"]
  const pacing = pacingOf(raw, target)
  const backend = over({ mode: "none" }, raw["backend"])
  return {
    ...lane,
    sip: over({ lifecycle: "standing" }, raw["sip"]),
    backend: isTable(backend) ? { ...backend, http_budget: over(HTTP_BUDGET, backend["http_budget"]) } : backend,
    ...(target === undefined ? {} : { target }),
    ...(pacing === undefined ? {} : { pacing })
  }
}

export * as LaneDefaults from "./lane-defaults.js"
