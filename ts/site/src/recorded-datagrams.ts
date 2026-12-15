/**
 * The DATAGRAMS OF A RUN'S RECORDING, placed on sockets and stamped in time,
 * for the pcapng encoder: every leg's recorded lines merged in time order
 * (ties by leg name, then by `seq`).
 *
 * Each leg talks to one peer, the run's `route_target`: an `out` line goes
 * from the leg's socket to the peer, an `in` line from the peer to the leg's
 * socket. A line's time is the run's wall-clock start (`wall_started_at_ms`,
 * the UNIX epoch where the run states none) plus its `at_us`: on a virtual
 * clock the wall span of a long call is a few milliseconds, so the wall time
 * alone never places a line.
 *
 * Every leg gets a socket of its own, none the peer's and none with port 0.
 * In leg-name order, each leg takes the first of rules 1 and 2 that names a
 * socket no earlier leg holds; then, in the same order, each leg left takes
 * rule 3:
 * 1. the address the run bound the leg's endpoint at (`endpoint_addresses`),
 *    where its port is not 0 and no other leg sits on that endpoint;
 * 2. the sent-by of the top Via of the leg's first `out` request, where it is
 *    an IP literal with a port other than 0 (5060 where it states none);
 * 3. a synthesized one: the leg's own address (its endpoint's, else its
 *    sent-by's) where it is a loopback address of the peer's family, else the
 *    peer's address where that is a loopback one, else 192.0.2.1 (RFC 5737)
 *    or 2001:db8::1 (RFC 3849) by the peer's family; on the first port from
 *    5060 up that leaves the socket free.
 *
 * A `route_target` that is no IP socket, or names port 0, is placed at
 * 198.51.100.1:5060 (RFC 5737).
 */
import { Bundle, Wire } from "@sip/contracts"
import * as Schema from "effect/Schema"
import { isIP } from "node:net"
import type { Pcapng } from "./pcapng.ts"

/** What a run's bundle states that places its recorded datagrams. */
export interface RunWire {
  /** Each leg's recorded lines, by leg name. */
  readonly legs: ReadonlyMap<string, ReadonlyArray<Bundle.RecordedMessage>>
  readonly config: Pick<Bundle.RunConfig, "route_target" | "endpoint_addresses">
  readonly timing: Pick<Bundle.RunTiming, "wall_started_at_ms"> | undefined
  /** The endpoint each leg's actor sits on, by leg name; a leg it does not name has no endpoint address. */
  readonly endpointOfLeg: ReadonlyMap<string, string>
}

/** What a run's document (`pivot.json`) states that seats each leg: its actor, and the actor's endpoint. */
export const Seating = Schema.Struct({
  legs: Schema.Array(Schema.Struct({ id: Schema.String, actor: Schema.String })),
  actors: Schema.Array(Schema.Struct({ id: Schema.String, endpoint: Schema.String }))
})
export interface Seating extends Schema.Schema.Type<typeof Seating> {}

/** The endpoint each leg's actor sits on, by leg name. */
export const endpointOfLegOf = (seating: Seating): ReadonlyMap<string, string> => {
  const endpointOf = new Map(seating.actors.map((actor) => [actor.id, actor.endpoint]))
  return new Map(seating.legs.flatMap((leg) => {
    const endpoint = endpointOf.get(leg.actor)
    return endpoint === undefined ? [] : [[leg.id, endpoint] as const]
  }))
}

/** The port a sent-by without one names: the default, 5060 over UDP (RFC 3261 §18.2.2, §19.1.2). */
const SIP_PORT = 5060

/** Where a `route_target` that is no IP socket, or names port 0, is placed (RFC 5737). */
const UNPLACED_PEER: Pcapng.Socket = { ip: Uint8Array.of(198, 51, 100, 1), port: SIP_PORT }

/** The synthesized address of a leg whose own and whose peer's are no loopback, by IP version (RFC 5737, RFC 3849). */
const DOCUMENTATION_IPV4 = Uint8Array.of(192, 0, 2, 1)
const DOCUMENTATION_IPV6 = Uint8Array.of(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)

/** The datagrams of `run`, in time order, each from its sender's socket to its receiver's; a line whose bytes do not decode (`Wire.datagramOf`) throws. */
export const datagramsOf = (run: RunWire): ReadonlyArray<Pcapng.Datagram> => {
  const target = socketOf(run.config.route_target)
  const peer = target === undefined || target.port === 0 ? UNPLACED_PEER : target
  const sockets = legSocketsOf(run, peer)
  const start = (run.timing?.wall_started_at_ms ?? 0) * 1000
  const lines = [...run.legs].flatMap(([leg, messages]) => messages.map((message) => ({ leg, message })))
  lines.sort((a, b) =>
    a.message.at_us - b.message.at_us || compareNames(a.leg, b.leg) || a.message.seq - b.message.seq
  )
  return lines.map(({ leg, message }) => {
    const own = sockets.get(leg)!
    return {
      tsUs: start + message.at_us,
      src: message.dir === "out" ? own : peer,
      dst: message.dir === "out" ? peer : own,
      bytes: Wire.datagramOf(message),
      label: `${leg} seq ${message.seq}`
    }
  })
}

/**
 * Each leg's socket, by the rule the module states: every leg the first two
 * rules place is placed before any socket is synthesized, so a synthesized
 * socket never takes one a later leg states.
 */
const legSocketsOf = (run: RunWire, peer: Pcapng.Socket): ReadonlyMap<string, Pcapng.Socket> => {
  const taken = new Set([keyOf(peer)])
  const sockets = new Map<string, Pcapng.Socket>()
  const legs = [...run.legs.keys()].sort(compareNames)
  const seated = (endpoint: string) => legs.filter((leg) => run.endpointOfLeg.get(leg) === endpoint).length
  const claims = legs.map((leg) => {
    const endpoint = run.endpointOfLeg.get(leg)
    const boundAt = endpoint === undefined ? undefined : run.config.endpoint_addresses?.[endpoint]
    const bound = boundAt === undefined ? undefined : socketOf(boundAt)
    const stated = endpoint !== undefined && seated(endpoint) === 1 ? bound : undefined
    const sentBy = sentByOf(run.legs.get(leg) ?? [])
    return { leg, own: bound ?? sentBy, candidates: [stated, sentBy] }
  })
  const take = (leg: string, socket: Pcapng.Socket) => {
    taken.add(keyOf(socket))
    sockets.set(leg, socket)
  }
  for (const { leg, candidates } of claims) {
    const socket = candidates.find((one) => one !== undefined && one.port !== 0 && !taken.has(keyOf(one)))
    if (socket !== undefined) take(leg, socket)
  }
  for (const { leg, own } of claims) {
    if (!sockets.has(leg)) take(leg, synthesized(own, peer, taken))
  }
  return sockets
}

/** The top Via's sent-by of the first `out` request of a leg's lines, where it names an IP socket. */
const sentByOf = (messages: ReadonlyArray<Bundle.RecordedMessage>): Pcapng.Socket | undefined => {
  for (const message of messages) {
    if (message.dir !== "out") continue
    const head = Bundle.recordedHeadOf(message)
    if (head.method === undefined) continue
    return head.topViaSentBy === undefined ? undefined : socketOf(head.topViaSentBy, SIP_PORT)
  }
  return undefined
}

/** A socket of the module's third rule, for a leg whose own address (any port) is `own`. */
const synthesized = (
  own: Pcapng.Socket | undefined,
  peer: Pcapng.Socket,
  taken: ReadonlySet<string>
): Pcapng.Socket => {
  const family = peer.ip.length
  const ip = own !== undefined && own.ip.length === family && isLoopback(own.ip)
    ? own.ip
    : isLoopback(peer.ip)
    ? peer.ip
    : family === 4
    ? DOCUMENTATION_IPV4
    : DOCUMENTATION_IPV6
  let port = SIP_PORT
  while (taken.has(keyOf({ ip, port }))) port++
  return { ip, port }
}

const isLoopback = (ip: Uint8Array): boolean =>
  ip.length === 4 ? ip[0] === 127 : ip.every((byte, at) => byte === (at === 15 ? 1 : 0))

const keyOf = (socket: Pcapng.Socket): string => `${socket.ip.join(".")}/${socket.port}`

const compareNames = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/**
 * The IP socket `hostport` names (`a.b.c.d:port`, `[v6]:port`), the port
 * `defaultPort` where it states none; undefined for a hostname, or a port it
 * needs and lacks.
 */
export const socketOf = (hostport: string, defaultPort?: number): Pcapng.Socket | undefined => {
  const bracketed = /^\[([^\]]+)\](?::(\d+))?$/.exec(hostport)
  const plain = /^([^:]+)(?::(\d+))?$/.exec(hostport)
  const [host, port] = bracketed !== null ? [bracketed[1]!, bracketed[2]] : plain !== null ? [plain[1]!, plain[2]] : []
  if (host === undefined) return undefined
  const ip = ipBytesOf(host)
  const number = port === undefined ? defaultPort : Number(port)
  return ip === undefined || number === undefined || number > 0xffff ? undefined : { ip, port: number }
}

/** The bytes of an IP literal, in network order; undefined for anything else. */
const ipBytesOf = (text: string): Uint8Array | undefined => {
  const host = text.replace(/%.*$/, "")
  switch (isIP(host)) {
    case 4:
      return Uint8Array.from(host.split(".").map(Number))
    case 6:
      return ipv6BytesOf(host)
    default:
      return undefined
  }
}

/** An IPv6 literal `isIP` accepted, `::` and a dotted IPv4 tail included, as its 16 bytes. */
const ipv6BytesOf = (host: string): Uint8Array => {
  const dotted = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(host)
  const words = (part: string): Array<number> => (part === "" ? [] : part.split(":").map((word) => parseInt(word, 16)))
  const tail = dotted === null ? [] : (() => {
    const [a, b, c, d] = dotted[2]!.split(".").map(Number)
    return [(a! << 8) | b!, (c! << 8) | d!]
  })()
  const text = dotted === null ? host : dotted[1]!.endsWith("::") ? dotted[1]! : dotted[1]!.slice(0, -1)
  const [left = "", right] = text.split("::")
  const head = words(left)
  const rest = [...(right === undefined ? [] : words(right)), ...tail]
  const all = right === undefined ? [...head, ...tail] : [...head, ...Array(8 - head.length - rest.length).fill(0), ...rest]
  const bytes = new Uint8Array(16)
  all.forEach((word, at) => {
    bytes[2 * at] = word >> 8
    bytes[2 * at + 1] = word & 0xff
  })
  return bytes
}

export * as RecordedDatagrams from "./recorded-datagrams.ts"
