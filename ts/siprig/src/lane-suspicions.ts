/**
 * What the lane file of a hosted lane, set against this host and the time,
 * makes its calls likely to fail on: a side of the system where nothing takes
 * SIP; both sides of the system at one IP address; a party over TCP that does not listen; a certificate out of its dates,
 * or that the lane's authority does not vouch for; SRTP whose keys are sent in clear; drawn calls that lose messages, asked of a party on connections.
 * Each is said and the calls are placed: none refuses the lane.
 */
import { type LaneEnd, type LaneFuzz, LaneView } from "@sip/rig"
import * as Clock from "effect/Clock"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import { X509Certificate } from "node:crypto"
import { createSocket } from "node:dgram"
import { connect, isIPv6 } from "node:net"
import * as path from "node:path"
import { routesItself } from "./runner-part.ts"

/** The host of `address` (`ip:port`, an IPv6 one bracketed), unbracketed. */
const hostOf = (address: string): string => address.slice(0, address.lastIndexOf(":")).replace(/^\[(.*)\]$/, "$1")

const portOf = (address: string): number => Number(address.slice(address.lastIndexOf(":") + 1))

/**
 * Whether `address` (`ip:port`, an IPv6 one bracketed) is this host's with no
 * UDP socket bound there: a bind succeeds. One refused as in use has a
 * socket; one refused for another reason is taken as another host's.
 */
const unboundAt = (address: string): Effect.Effect<boolean> =>
  Effect.callback<boolean>((resume) => {
    const host = hostOf(address)
    const socket = createSocket(isIPv6(host) ? "udp6" : "udp4")
    socket.once("error", () => socket.close(() => resume(Effect.succeed(false))))
    socket.bind(portOf(address), host, () => socket.close(() => resume(Effect.succeed(true))))
  })

/** How long a system has to take a connection before it is said to take none. */
const TAKEN_WITHIN = "2 seconds"

/** The errors of a connection that nothing took. */
const UNTAKEN = ["ECONNREFUSED", "EHOSTUNREACH", "ENETUNREACH", "ETIMEDOUT"]

/** Whether nothing takes a TCP connection at `address`, asked from the host of the party `from`. */
const untakenAt = (address: string, from: string): Effect.Effect<boolean> =>
  Effect.callback<boolean>((resume) => {
    const socket = connect({ host: hostOf(address), port: portOf(address), localAddress: hostOf(from) })
    socket.once("connect", () => {
      socket.destroy()
      resume(Effect.succeed(false))
    })
    socket.once("error", (error: NodeJS.ErrnoException) => resume(Effect.succeed(UNTAKEN.includes(error.code ?? ""))))
    return Effect.sync(() => void socket.destroy())
  }).pipe(Effect.timeoutOrElse({ duration: TAKEN_WITHIN, orElse: () => Effect.succeed(true) }))

/** The sides of the system of `lane` that a party on UDP faces, each once. */
const udpSides = ({ chain, sip: { ingress, over } }: LaneView.Hosted): ReadonlyArray<string> => [
  ...new Set([
    ...(over?.caller === undefined ? [ingress] : []),
    ...(over?.called === undefined ? [LaneView.calledSideApart(chain) ?? ingress] : [])
  ])
]

/** What of the sides of the system of `lane` nothing takes SIP at. */
export const unheard = (lane: LaneView.Hosted): Effect.Effect<ReadonlyArray<string>> =>
  Effect.gen(function*() {
    const up = lane.loaded.lane.sip?.up
    const how = up === undefined ? "" : `: ${up}`
    const unbound = yield* Effect.filter(udpSides(lane), unboundAt)
    const asked = new Map(LaneView.partiesOf(lane).map(({ address, outsides: [outside] }) => [outside!.split("@").at(-1)!, address]))
    const untaken = yield* Effect.filter([...asked], ([side, party]) => untakenAt(side, party), { concurrency: "unbounded" })
    return [
      ...(unbound.length === 0 ? [] : [`nothing takes SIP at ${unbound.join(", ")}${how}`]),
      ...(untaken.length === 0 ? [] : [`nothing takes a connection at ${untaken.map(([side]) => side).join(", ")}${how}`])
    ]
  })

const PEM = /-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g

const certificatesIn = (text: string): ReadonlyArray<X509Certificate> => (text.match(PEM) ?? []).map((pem) => new X509Certificate(pem))

/** Whether `authority` signed `one`. */
const signed = (authority: X509Certificate, one: X509Certificate): boolean => one.checkIssued(authority) && one.verify(authority.publicKey)

/** Whether one of `authorities` signed the first of `chain`, or each of `chain` is signed by the next up to one that is. */
const isVouchedFor = ([one, ...above]: ReadonlyArray<X509Certificate>, authorities: ReadonlyArray<X509Certificate>): boolean =>
  one !== undefined && (authorities.some((authority) => signed(authority, one)) || (above[0] !== undefined && signed(above[0], one) && isVouchedFor(above, authorities)))

/** What the certificates `chain` of the file `own`, and those of the authority in the file `ca`, are suspected of at `now`. */
const ofCertificates = (own: string, chain: ReadonlyArray<X509Certificate>, ca: string, authorities: ReadonlyArray<X509Certificate>, now: number): ReadonlyArray<string> => {
  const dated = ([[own, chain], [ca, authorities]] as const).flatMap(([file, those]) =>
    those.flatMap(({ validFrom, validTo }) =>
      now > Date.parse(validTo)
        ? [`the certificate ${file} expired on ${validTo}: make another`]
        : now < Date.parse(validFrom)
        ? [`the certificate ${file} is not valid before ${validFrom}: check the clock of this host, or make another`]
        : []))
  return isVouchedFor(chain, authorities) ? dated : [...dated, `the certificate ${own} is one that ${ca} does not vouch for: the system refuses the party unless it trusts the signer by other means`]
}

/** What the certificates of the parties connected as `tls` says are suspected of. Files that do not read are the replay's and the generator's to name. */
const uncertified = ({ certificates, name }: NonNullable<LaneEnd.Connection["tls"]>) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    const now = yield* Clock.currentTimeMillis
    const [own, ca] = [`${name}.pem`, "ca.pem"].map((file) => path.join(certificates, file)) as [string, string]
    const [chain, authorities] = yield* Effect.all([own, ca].map((file) => Effect.flatMap(fs.readFileString(file), (text) => Effect.try(() => certificatesIn(text)))))
    return chain!.length === 0 || authorities!.length === 0 ? [] : ofCertificates(own, chain!, ca, authorities!, now)
  }).pipe(Effect.orElseSucceed((): ReadonlyArray<string> => []))

/** The word of a draw, and the start of a rate, that loses a message. */
const LOSES = /^lost-message(:|=(?!0*\.?0*$))/

/** What calls drawn on `lane`, which states `fuzz`, among `cells` are suspected of: a loss of messages does nothing to a party on connections. */
export const unlostOf = (lane: LaneView.Hosted, fuzz: LaneFuzz.ByAddress, cells: string): string | undefined => {
  const asked = [...cells.split(/[,|]/), ...(fuzz.rates ?? [])].find((word) => LOSES.test(word.trim()))
  const parties = LaneView.fuzzPartiesOf(lane, fuzz)
  return asked === undefined || parties.length === 0
    ? undefined
    : `${asked.trim()} asks for messages lost, and a connection loses none: nothing is lost of what goes to or from ${parties.map(({ address }) => address).join(" and ")}`
}

/** The parties of `lane` over TCP that do not listen: a system that opens a connection for what it sends one never reaches it. */
export const unreached = (lane: LaneView.Hosted): ReadonlyArray<string> =>
  LaneView.partiesOf(lane).filter(({ listens, transport }) => transport === "tcp" && !listens).map(({ address }) =>
    `${address} is over TCP and does not listen: a system that opens a connection of its own for a request, as the BYE of the other party, does not reach it`)

/** The one IP address of both sides of `lane`'s system, where its requests are checked to come from the side of whom they reach and a party on connections listens: on a connection the system opens, its port tells no side. A called end on connections that each dial pins needs that one address (`hostedRefusalOf`). */
export const sharedOf = (lane: LaneView.Hosted): ReadonlyArray<string> => {
  const called = LaneView.calledSideApart(lane.chain)
  const isShared = called !== undefined && hostOf(called) === hostOf(lane.sip.ingress)
  const advice = lane.sip.over?.called === undefined ? ". Give each side an address of its own" : ""
  return isShared && LaneView.partiesOf(lane).some(({ listens }) => listens) && !routesItself(lane)
    ? [`${hostOf(called)} is the address of both sides of the system: a request it sends from the wrong side, on a connection it opens, is not told from one of the right side${advice}`]
    : []
}

/** The ends of `lane` whose SRTP keys are readable on the way: they are in the descriptions, and its SIP is not over TLS (RFC 4568 §8). */
export const readable = (lane: LaneView.Hosted): ReadonlyArray<string> => {
  if (!lane.chain.media) return []
  const { caller_addresses, caller_host, called, over } = lane.sip
  const places = { caller: caller_addresses ?? [caller_host], called: called.kind === "fixed" ? called.addresses : [called.host] }
  return (["caller", "called"] as const).filter((end) => lane.srtp?.[end] !== undefined && over?.[end]?.transport !== "tls").map((end) =>
    `${places[end].join(" and ")} states the keys of its SRTP in its descriptions, and its SIP is not over TLS: whoever is on the way reads them`)
}

/** The ends of `lane` that state SRTP where its system carries no media: descriptions ride as stored, and nobody takes up what is stated. */
export const unused = (lane: LaneView.Hosted): ReadonlyArray<string> =>
  lane.chain.media
    ? []
    : (["caller", "called"] as const).filter((end) => lane.srtp?.[end] !== undefined).map((end) =>
      `the SRTP of the ${end} is stated on a lane whose system carries no media: its descriptions ride as stored, and no media is played`)

/** What `lane` is suspected of, one line each. */
export const suspicionsOf = (lane: LaneView.Hosted) =>
  Effect.gen(function*() {
    const { over } = lane.sip
    const secured = [over?.caller?.tls, over?.called?.tls].filter((tls) => tls !== undefined)
    const certified = yield* Effect.forEach(secured, uncertified)
    return [...(yield* unheard(lane)), ...new Set(certified.flat()), ...unreached(lane), ...sharedOf(lane), ...readable(lane), ...unused(lane)]
  })

/** `suspicion` of the lane `id` as it is said. */
export const warningOf = (id: string, suspicion: string): string => `[sut] ${id}: warning: ${suspicion}`

export * as LaneSuspicions from "./lane-suspicions.ts"
