/**
 * An end of a lane's target, `[target.caller]` or `[target.called]` (`[caller]`
 * and `[called]` in the short form, where `at` stands for `host` or
 * `addresses`): where the rig's endpoints bind there, and what their SIP goes
 * over ({@link End}).
 *
 * A party over TCP or TLS keeps one connection to the side of the system that
 * faces it, which every call of the lane is on. So its address is a fixed one,
 * and the calls are told apart at fixed called addresses (`[correlation]`).
 *
 * `srtp` stands beside any transport. Its keys are in the party's descriptions
 * (SDES, RFC 4568); a list names the suites it offers and takes, in its order.
 */
import * as Schema from "effect/Schema"
import { isIP } from "node:net"
import * as path from "node:path"
import { HostPort, hostOf, portOf } from "./host-port.js"
import { Text } from "./manifest-file.js"

/** What an end's SIP goes over. */
export const TRANSPORTS = ["udp", "tcp", "tls"] as const

/** The suites of an end's SRTP, in the order one that names none offers them. */
export const SUITES = ["AEAD_AES_256_GCM", "AEAD_AES_128_GCM", "AES_CM_128_HMAC_SHA1_80"] as const

/** An end as a lane file states it. */
export const End = Schema.Struct({
  host: Schema.optionalKey(Text).annotateKey({ description: "The host the parties of this end bind at, each at a port the OS places. In place of `addresses`." }),
  addresses: Schema.optionalKey(Schema.NonEmptyArray(HostPort)).annotateKey({
    description: "In place of `host`, fixed addresses, the n-th party of a case at the n-th: of a called end whose system dials a configured address, and of any end over TCP or TLS. A case with more parties there than addresses does not run."
  }),
  transport: Schema.optionalKey(Schema.Literals(TRANSPORTS)).annotateKey({
    description: "What the SIP of this end goes over. Over tcp and tls each party keeps one connection to the side of the system that faces it, which every call of the lane shares: the lane then states fixed addresses and a [correlation].",
    default: "udp"
  }),
  listens: Schema.optionalKey(Schema.Boolean).annotateKey({
    description: "Over tcp and tls, whether the system may open a connection to the parties of this end. Where it may not, an attempt is refused and counted, and the calls go on. Keep it true over tcp, where a system has only the party's address to send a request to.",
    default: true
  }),
  certificates: Schema.optionalKey(Text).annotateKey({ description: "Over tls, and required there: the directory of ca.pem, <name>.pem and <name>.key, from the lane file's own." }),
  name: Schema.optionalKey(Text).annotateKey({ description: "Over tls, and required there: the name the parties' own certificate is for." }),
  system_name: Schema.optionalKey(Text).annotateKey({ description: "Over tls, and required there: the name the system's certificate is for." }),
  srtp: Schema.optionalKey(Schema.Union([Schema.Boolean, Schema.NonEmptyArray(Schema.Literals(SUITES))])).annotateKey({
    description: "Whether the media of the parties of this end is SRTP, its keys in their descriptions (RFC 4568), or the suites it is under, in the order the parties offer them. True is every suite, in the order listed here; false is RTP. The keys are readable on the way where the SIP of this end is not over tls.",
    default: false
  })
})
export interface End extends Schema.Schema.Type<typeof End> {}

/** The SRTP of one end (`pivot-replay` `SrtpEnd`): every suite where it names none. */
export interface Secured {
  readonly suites?: ReadonlyArray<(typeof SUITES)[number]>
}

/** The ends of a lane whose media is SRTP (`pivot-replay` `SrtpEnds`). */
export interface SecuredEnds {
  readonly caller?: Secured
  readonly called?: Secured
}

/** The ends of `target` whose media is SRTP; `undefined` where neither's is. */
export const securedOf = (target: { readonly caller?: End; readonly called?: End } | undefined): SecuredEnds | undefined => {
  const of = (which: "caller" | "called"): SecuredEnds => {
    const srtp = target?.[which]?.srtp
    return srtp === undefined || srtp === false ? {} : { [which]: srtp === true ? {} : { suites: srtp } }
  }
  const ends = { ...of("caller"), ...of("called") }
  return Object.keys(ends).length === 0 ? undefined : ends
}

/** How the parties of an end over TCP or TLS are connected to the system. */
export interface Connection {
  readonly transport: "tcp" | "tls"
  readonly listens: boolean
  /** The side of the system that faces them, which they connect to. */
  readonly system: string
  /** Over TLS alone. */
  readonly tls?: { readonly certificates: string; readonly name: string; readonly system_name: string }
}

/** A party on connections as the replay's batch-spec and the generator's `--parties` file state it (`sip-mux` `PartySpec`). */
export interface Party {
  readonly address: string
  readonly transport: "tcp" | "tls"
  readonly listens: boolean
  readonly outsides: ReadonlyArray<string>
  readonly certificates?: string
  readonly name?: string
}

/** Whether `end` is over TCP or TLS. */
export const isConnected = (end: End | undefined): boolean => end?.transport === "tcp" || end?.transport === "tls"

/** The connection of `end` of the lane file `file` to the side `system`; none over UDP. */
export const connectionOf = (end: End, system: string, file: string): Connection | undefined => {
  const { certificates, listens = true, name, system_name, transport } = end
  if (transport !== "tcp" && transport !== "tls") return undefined
  const tls = certificates === undefined || name === undefined || system_name === undefined
    ? {}
    : { tls: { certificates: path.resolve(path.dirname(file), certificates), name, system_name } }
  return { transport, listens, system, ...tls }
}

/** The party at `address` of an end connected as `connection` says. */
export const partyAt = (address: string, { listens, system, tls, transport }: Connection): Party => ({
  address,
  transport,
  listens,
  outsides: [tls === undefined ? system : `${tls.system_name}@${system}`],
  ...(tls === undefined ? {} : { certificates: tls.certificates, name: tls.name })
})

/** The keys an end states over TLS, and what each one says. */
const OF_TLS = {
  certificates: "the directory of ca.pem, <name>.pem and <name>.key",
  name: "the name its own certificate is for",
  system_name: "the name the system's certificate is for"
} as const
const TLS_KEYS = Object.keys(OF_TLS) as ReadonlyArray<keyof typeof OF_TLS>

/** Why `end`, the lane's `which` one facing the side `system`, does not hold, or `undefined`. */
export const meaningOf = (which: "caller" | "called", end: End, system: string): string | undefined => {
  const { addresses, host, transport } = end
  if ((host === undefined) === (addresses === undefined)) return `target.${which}: states one of host and addresses (at, in the plain form)`
  if (transport !== "tls") {
    const stated = TLS_KEYS.find((key) => end[key] !== undefined)
    if (stated !== undefined) return `target.${which}.${stated}: ${OF_TLS[stated]}, of an end over TLS: state transport = "tls" with it`
  }
  if (transport !== "tcp" && transport !== "tls") {
    if (end.listens !== undefined) return `target.${which}.listens: whether the system may connect to it, of an end over TCP or TLS: state transport = "tcp" or "tls" with it`
    return which === "caller" && addresses !== undefined
      ? `target.caller.addresses: a caller over UDP binds a port the OS places: state its host alone`
      : undefined
  }
  if (transport === "tls") {
    const lacks = TLS_KEYS.filter((key) => end[key] === undefined)
    if (lacks.length > 0) return `target.${which}: an end over TLS states ${lacks.map((key) => `${key}, ${OF_TLS[key]}`).join("; ")}`
  }
  if (addresses === undefined) return `target.${which}: an end over ${transport.toUpperCase()} keeps one connection from one address: state it with its port, "${host}:5060"`
  const named = addresses.find((address) => isIP(hostOf(address)) === 0)
  if (named !== undefined) return `target.${which}: ${named}: an end over ${transport.toUpperCase()} binds an IP address: state one`
  if (isIP(hostOf(system)) === 0 || portOf(system) === 0) return `target.${which}: it connects to the system at ${system}: state the IP address and the port that side of the system listens at`
  return undefined
}

type Table = Readonly<Record<string, unknown>>

const tableAt = (table: Table, key: string): Table => {
  const value = table[key]
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Table) : {}
}

/** Why the lane file's TOML value `raw` is none of a simulated lane, one of its ends being over TCP or TLS, or `undefined`: read as stated, before a key such a lane lacks is asked for. */
export const simulatedRefusalOf = (raw: unknown): string | undefined => {
  const file = tableAt({ raw }, "raw")
  if (file["clock"] !== "simulated") return undefined
  const target = tableAt(file, "target")
  const ends = (["caller", "called"] as const).flatMap((which) => [[which, tableAt(file, which)], [`target.${which}`, tableAt(target, which)]] as const)
  const connected = ends.find(([, { transport }]) => transport === "tcp" || transport === "tls")
  return connected === undefined
    ? undefined
    : `${connected[0]}.transport: a simulated lane's system runs in process, on no connection, and so do the calls a program places on it: ` +
      `leave transport out, or state clock = "real" and in system the address of one that takes ${String(connected[1]["transport"]).toUpperCase()}`
}

export * as LaneEnd from "./lane-end.js"
