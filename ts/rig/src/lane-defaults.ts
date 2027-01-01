/**
 * What a lane file leaves unsaid: its short form, a system named by its
 * address ({@link PLAIN}), and the default of every key a lane on the real
 * clock does not state.
 *
 * The short form is read as the `[target]` and `[sip]` it stands for. Its
 * media is judged by audio, which follows a system that re-originates RTP, and
 * its calls run four at once, or one at a time where nothing tells them apart
 * at a fixed called address.
 * A key the file states is never overridden.
 */
import * as Schema from "effect/Schema"
import { isIPv6 } from "node:net"
import { HostPort, portOf } from "./host-port.js"
import { End } from "./lane-end.js"
import { Text } from "./manifest-file.js"

type Table = Readonly<Record<string, unknown>>

const isTable = (value: unknown): value is Table => typeof value === "object" && value !== null && !Array.isArray(value)

/** The system's budget for a backend request, read by no lane whose backend is `none`. */
export const HTTP_BUDGET = { new_call_ms: 2000, follow_up_ms: 2000, transit_ms: 1 }

/** A campaign's pace on a lane on the real clock that states none and takes no {@link PACE}. */
export const UNSTATED_PACE = { concurrency: 50, starts_per_second: 10, timing_tolerance_ms: 20 }

/** A campaign's pace on a simulated lane that states none. */
export const SIMULATED_PACE = { concurrency: 4, timing_tolerance_ms: 20 }

/** A campaign's pace: one cell at a time, the only one that tells calls apart with no `[correlation]`. */
export const PACE = { concurrency: 1, starts_per_second: 5, timing_tolerance_ms: 250 }

const { addresses: _addresses, host: _host, ...OF_AN_END } = End.fields

/** An end in the short form, where its SIP does not go over UDP: {@link End}, its `at` in place of `host` and `addresses`. */
const PlainEnd = Schema.Struct({
  at: Schema.Union([Text, Schema.NonEmptyArray(HostPort)]).annotateKey({ description: "What the string or the list in its place would be: the party's address and port, a list of them, or a host alone." }),
  ...OF_AN_END
})

/** The keys of the short form, which {@link filled} reads before the lane's schema sees the file. */
export const PLAIN = {
  system: Schema.optionalKey(Schema.Union([
    HostPort,
    Schema.Struct({
      caller_side: Schema.optionalKey(HostPort).annotateKey({ description: "host:port where the system takes SIP from the callers; called_side where absent." }),
      called_side: Schema.optionalKey(HostPort).annotateKey({ description: "host:port where it takes SIP from the called parties; caller_side where absent." })
    })
  ])).annotateKey({ description: "host:port where the system under test takes SIP, or one per side. With it a lane needs no [target] and no [sip]." }),
  caller: Schema.optionalKey(Schema.Union([Text, PlainEnd])).annotateKey({ description: "With `system`: the host the callers bind at, each at a port the OS places; the system's own host where that is on loopback. A table where their SIP goes over TCP or TLS." }),
  called: Schema.optionalKey(Schema.Union([Text, Schema.NonEmptyArray(HostPort), PlainEnd])).annotateKey({ description: "With `system`: where the called parties bind. host:port, or a list whose n-th is the n-th called party's: fixed, as a system that dials a configured address needs; a host alone: any port there, and the callers' host where absent. A table where their SIP goes over TCP or TLS." }),
  managed: Schema.optionalKey(Schema.Boolean).annotateKey({ description: "With `system`: whether the rig starts the system for a run and stops it after.", default: false })
}

/** `stated` over `defaults`, key by key; as it is where it is no table. */
const over = (defaults: Table, stated: unknown): unknown => (stated === undefined ? defaults : isTable(stated) ? { ...defaults, ...stated } : stated)

/** Whether `target` fixes the addresses its called parties bind. */
const fixesCalled = (target: unknown): boolean => {
  const called = isTable(target) ? target["called"] : undefined
  return isTable(called) && called["addresses"] !== undefined
}

/** The calls at once of a lane in the short form, where each reaches its own cell. */
export const SIDE_BY_SIDE = 4

/** Whether `address` names a port. */
const hasPort = (address: string): boolean => !isIPv6(address) && /:\d+$/.test(address)

/** The caller's host where the short form states none: the loopback address `side` is at, else none. */
const callerBeside = (side: unknown): string | undefined => {
  const host = typeof side === "string" ? side.slice(0, side.lastIndexOf(":")) : ""
  return host.startsWith("127.") ? host : host === "[::1]" ? "::1" : undefined
}

/** Where an end `stated` as an address, a list of them or a host binds. */
const placeOf = (stated: unknown): Table => typeof stated === "string" ? hasPort(stated) ? { addresses: [stated] } : { host: stated } : { addresses: stated }

/** The end `stated` as a table, its `at` read as {@link placeOf}. */
const endOf = ({ at, ...rest }: Table): Table => ({ ...(at === undefined ? {} : placeOf(at)), ...rest })

/** The `[target]` the short form's `system`, `caller` and `called` stand for. */
const targetOf = ({ system, caller, called }: Table): Table => {
  const sides = isTable(system) ? system : { caller_side: system }
  const host = caller ?? callerBeside(sides["caller_side"])
  const end = isTable(called) ? endOf(called) : called === undefined ? isTable(host) ? undefined : { host } : placeOf(called)
  return {
    chain: [sides],
    ...(host === undefined ? {} : { caller: isTable(host) ? endOf(host) : { host }, ...(end === undefined ? {} : { called: end }) })
  }
}

/** `raw` with its short form read as the tables it stands for; as it is where it states no `system`, or a `[target]` beside it. */
const unfolded = (raw: Table): Table => {
  if (raw["system"] === undefined || raw["target"] !== undefined) return raw
  const { system: _system, caller: _caller, called: _called, managed, ...rest } = raw
  const target = targetOf(raw)
  const lifecycle = managed === true ? "managed" : "standing"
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

/** Whether `address` is one a party binds: with its port, a string. */
const isPlaced = (address: unknown): address is string => typeof address === "string" && hasPort(address)

/** The first fixed address of the end `which` of `target`. */
const firstOf = (target: unknown, which: "caller" | "called"): string | undefined => {
  const end = isTable(target) ? target[which] : undefined
  const [first] = isTable(end) && Array.isArray(end["addresses"]) ? end["addresses"] : []
  return isPlaced(first) ? first : undefined
}

/**
 * The `[fuzz]` table `stated` with the parties of the ends of `target` where
 * it states none: the called party at the called end's first address, the
 * caller at the caller end's, or, on a host alone, there at the port before
 * the called party's.
 */
const fuzzOf = (stated: unknown, target: unknown): unknown => {
  if (!isTable(stated)) return stated
  const called = stated["called"] ?? firstOf(target, "called")
  const end = isTable(target) ? target["caller"] : undefined
  const host = isTable(end) && typeof end["host"] === "string" ? end["host"] : undefined
  const beside = stated["called"] === undefined && host !== undefined && isPlaced(called)
    ? `${isIPv6(host) ? `[${host}]` : host}:${portOf(called) - 1}`
    : undefined
  const caller = stated["caller"] ?? firstOf(target, "caller") ?? beside
  return { ...stated, ...(called === undefined ? {} : { called }), ...(caller === undefined ? {} : { caller }) }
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
    ...(raw["fuzz"] === undefined ? {} : { fuzz: fuzzOf(raw["fuzz"], target) }),
    ...(pacing === undefined ? {} : { pacing })
  }
}

export * as LaneDefaults from "./lane-defaults.js"
