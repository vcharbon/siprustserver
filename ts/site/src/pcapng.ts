/**
 * PCAPNG ENCODING of UDP datagrams: one section header, its one raw-IP
 * interface (LINKTYPE_RAW, the IP version read off the first nibble), then one
 * enhanced packet block per datagram, in the order given, its payload framed
 * as IPv4 where both ends are IPv4 and as IPv6 otherwise (an IPv4 end written
 * as its mapped IPv6 address).
 *
 * Little-endian, microsecond timestamps (the format's default resolution).
 * Every UDP checksum is computed over its pseudo header (RFC 768), as IPv6
 * requires (RFC 8200 §8.1). A payload longer than one UDP datagram carries
 * fails the whole encoding, naming the datagram: none is ever left out.
 */
import { Effect } from "effect"
import * as Schema from "effect/Schema"

/** An IP socket: the address's 4 (IPv4) or 16 (IPv6) bytes, in network order, and the port. */
export interface Socket {
  readonly ip: Uint8Array
  readonly port: number
}

/** One datagram to encode. */
export interface Datagram {
  /** Microseconds after the UNIX epoch. */
  readonly tsUs: number
  readonly src: Socket
  readonly dst: Socket
  /** The UDP payload. */
  readonly bytes: Uint8Array
  /** What an error calls the datagram. */
  readonly label: string
}

/** A datagram whose payload no UDP datagram of its IP version holds. */
export class DatagramTooLong extends Schema.TaggedError<DatagramTooLong>()("Pcapng.DatagramTooLong", {
  label: Schema.String,
  bytes: Schema.Number,
  limit: Schema.Number
}) {
  override get message(): string {
    return `datagram ${this.label} carries ${this.bytes} bytes, past the ${this.limit} one UDP datagram holds`
  }
}

/** The MIME type a pcapng file is served as. */
export const CONTENT_TYPE = "application/x-pcapng"

const SECTION_HEADER = 0x0a0d0d0a
const INTERFACE = 1
const ENHANCED_PACKET = 6
const BYTE_ORDER_MAGIC = 0x1a2b3c4d
const LINKTYPE_RAW = 101
const UDP = 17
const UDP_HEADER = 8
const IPV4_HEADER = 20
const IPV6_HEADER = 40
const LONGEST_IP_PACKET = 0xffff
const TTL = 64

/** The UDP payload ceiling: the IPv4 total length bounds it, the IPv6 UDP length field alone does. */
const payloadLimit = (v4: boolean): number => LONGEST_IP_PACKET - UDP_HEADER - (v4 ? IPV4_HEADER : 0)

/** The pcapng file of `datagrams`, each an enhanced packet block in the order given. */
export const encode = (datagrams: ReadonlyArray<Datagram>): Effect.Effect<Uint8Array, DatagramTooLong> =>
  Effect.gen(function*() {
    const blocks = [sectionHeader(), interfaceDescription()]
    for (const datagram of datagrams) {
      const v4 = datagram.src.ip.length === 4 && datagram.dst.ip.length === 4
      const limit = payloadLimit(v4)
      if (datagram.bytes.length > limit) {
        return yield* new DatagramTooLong({ label: datagram.label, bytes: datagram.bytes.length, limit })
      }
      blocks.push(packetBlock(datagram.tsUs, v4 ? ipv4Packet(datagram) : ipv6Packet(datagram)))
    }
    return concat(blocks)
  })

const sectionHeader = (): Uint8Array => {
  const body = new Uint8Array(16)
  const view = new DataView(body.buffer)
  view.setUint32(0, BYTE_ORDER_MAGIC, true)
  view.setUint16(4, 1, true)
  view.setUint16(6, 0, true)
  view.setBigInt64(8, -1n, true)
  return block(SECTION_HEADER, body)
}

const interfaceDescription = (): Uint8Array => {
  const body = new Uint8Array(8)
  new DataView(body.buffer).setUint16(0, LINKTYPE_RAW, true)
  return block(INTERFACE, body)
}

/** An enhanced packet block on interface 0: the timestamp split in its high and low 32 bits, the packet padded to 4 bytes. */
const packetBlock = (tsUs: number, packet: Uint8Array): Uint8Array => {
  const body = new Uint8Array(20 + padded(packet.length))
  const view = new DataView(body.buffer)
  view.setUint32(4, Math.floor(tsUs / 2 ** 32), true)
  view.setUint32(8, tsUs % 2 ** 32, true)
  view.setUint32(12, packet.length, true)
  view.setUint32(16, packet.length, true)
  body.set(packet, 20)
  return block(ENHANCED_PACKET, body)
}

/** A block of `kind` around `body` (its length a multiple of 4): the type, the total length before and after it. */
const block = (kind: number, body: Uint8Array): Uint8Array => {
  const total = 12 + body.length
  const out = new Uint8Array(total)
  const view = new DataView(out.buffer)
  view.setUint32(0, kind, true)
  view.setUint32(4, total, true)
  out.set(body, 8)
  view.setUint32(total - 4, total, true)
  return out
}

const ipv4Packet = (datagram: Datagram): Uint8Array => {
  const udpLength = UDP_HEADER + datagram.bytes.length
  const packet = new Uint8Array(IPV4_HEADER + udpLength)
  const view = new DataView(packet.buffer)
  packet.set([0x45, 0], 0)
  view.setUint16(2, packet.length)
  view.setUint16(6, 0x4000)
  packet.set([TTL, UDP], 8)
  packet.set(datagram.src.ip, 12)
  packet.set(datagram.dst.ip, 16)
  view.setUint16(10, ~onesSum([packet.subarray(0, IPV4_HEADER)]) & 0xffff)
  const pseudo = new Uint8Array(12)
  pseudo.set(datagram.src.ip, 0)
  pseudo.set(datagram.dst.ip, 4)
  new DataView(pseudo.buffer).setUint16(8, UDP)
  new DataView(pseudo.buffer).setUint16(10, udpLength)
  writeUdp(packet.subarray(IPV4_HEADER), pseudo, datagram)
  return packet
}

const ipv6Packet = (datagram: Datagram): Uint8Array => {
  const udpLength = UDP_HEADER + datagram.bytes.length
  const packet = new Uint8Array(IPV6_HEADER + udpLength)
  const view = new DataView(packet.buffer)
  packet[0] = 0x60
  view.setUint16(4, udpLength)
  packet.set([UDP, TTL], 6)
  const src = ipv6Of(datagram.src.ip)
  const dst = ipv6Of(datagram.dst.ip)
  packet.set(src, 8)
  packet.set(dst, 24)
  const pseudo = new Uint8Array(40)
  pseudo.set(src, 0)
  pseudo.set(dst, 16)
  new DataView(pseudo.buffer).setUint32(32, udpLength)
  pseudo[39] = UDP
  writeUdp(packet.subarray(IPV6_HEADER), pseudo, datagram)
  return packet
}

/** The UDP header and payload into `segment`, the checksum over `pseudo`; a zero checksum sent as all ones (RFC 768). */
const writeUdp = (segment: Uint8Array, pseudo: Uint8Array, datagram: Datagram): void => {
  const view = new DataView(segment.buffer, segment.byteOffset, segment.byteLength)
  view.setUint16(0, datagram.src.port)
  view.setUint16(2, datagram.dst.port)
  view.setUint16(4, segment.length)
  segment.set(datagram.bytes, UDP_HEADER)
  const checksum = ~onesSum([pseudo, segment]) & 0xffff
  view.setUint16(6, checksum === 0 ? 0xffff : checksum)
}

/** An IPv4 address as its mapped IPv6 address; an IPv6 one as is. */
const ipv6Of = (ip: Uint8Array): Uint8Array => {
  if (ip.length === 16) return ip
  const mapped = new Uint8Array(16)
  mapped.set([0xff, 0xff], 10)
  mapped.set(ip, 12)
  return mapped
}

/**
 * The one's-complement sum of `parts` read as one run of big-endian 16-bit
 * words (RFC 1071), an odd last byte padded with zero; every part but the last
 * is of even length.
 */
const onesSum = (parts: ReadonlyArray<Uint8Array>): number => {
  let sum = 0
  for (const part of parts) {
    for (let at = 0; at < part.length; at += 2) sum += (part[at]! << 8) | (part[at + 1] ?? 0)
    sum = (sum & 0xffff) + Math.floor(sum / 0x10000)
  }
  while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16)
  return sum
}

const padded = (length: number): number => Math.ceil(length / 4) * 4

const concat = (parts: ReadonlyArray<Uint8Array>): Uint8Array => {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0))
  let at = 0
  for (const part of parts) {
    out.set(part, at)
    at += part.length
  }
  return out
}

export * as Pcapng from "./pcapng.ts"
