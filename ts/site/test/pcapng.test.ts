/**
 * The pcapng encoder read back as a capture reader reads it: the section
 * header, its raw-IP interface and one enhanced packet block per datagram, each
 * with its timestamp, its IP and UDP headers around the payload given, and
 * checksums a receiver accepts (the one's-complement sum over what they cover
 * is all ones).
 */
import { Effect } from "effect"
import { describe, expect, it } from "vitest"
import { Pcapng } from "../src/pcapng.ts"

/** The blocks of a little-endian pcapng file: type and body, the trailing length checked against the leading one. */
const blocksOf = (file: Uint8Array) => {
  const view = new DataView(file.buffer, file.byteOffset, file.byteLength)
  const blocks: Array<{ type: number; body: DataView }> = []
  for (let at = 0; at < file.length;) {
    const length = view.getUint32(at + 4, true)
    expect(view.getUint32(at + length - 4, true)).toBe(length)
    blocks.push({ type: view.getUint32(at, true), body: new DataView(file.buffer, file.byteOffset + at + 8, length - 12) })
    at += length
  }
  return blocks
}

/** The one's-complement sum of `bytes` as big-endian 16-bit words, an odd last byte padded with zero. */
const onesSum = (bytes: Uint8Array): number => {
  let sum = 0
  for (let at = 0; at < bytes.length; at += 2) sum += (bytes[at]! << 8) | (bytes[at + 1] ?? 0)
  while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16)
  return sum
}

const join = (...parts: ReadonlyArray<Uint8Array | ReadonlyArray<number>>): Uint8Array => {
  const out: Array<number> = []
  for (const part of parts) out.push(...part)
  return Uint8Array.from(out)
}

const word16 = (value: number) => [value >> 8, value & 0xff]

const WALL_US = 1_797_105_592_150_000

describe("pcapng encoding of UDP datagrams", () => {
  it("reads back as one section, one raw-IP interface and a packet per datagram, payload and checksums whole", async () => {
    const invite = new TextEncoder().encode("INVITE sip:555@192.0.2.20 SIP/2.0\r\nContent-Length: 0\r\n\r\nX")
    const ok = new TextEncoder().encode("SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n")
    const v4 = { ip: Uint8Array.of(192, 0, 2, 10), port: 5060 }
    const peer4 = { ip: Uint8Array.of(192, 0, 2, 20), port: 5080 }
    const v6 = { ip: Uint8Array.of(0x20, 0x01, 0x0d, 0xb8, ...Array(11).fill(0), 0x10), port: 5062 }
    const peer6 = { ip: Uint8Array.of(0x20, 0x01, 0x0d, 0xb8, ...Array(11).fill(0), 0x20), port: 5080 }
    expect(invite.length % 2).toBe(1)

    const file = await Effect.runPromise(Pcapng.encode([
      { tsUs: WALL_US + 697, src: v4, dst: peer4, bytes: invite, label: "A seq 1" },
      { tsUs: WALL_US + 6892, src: peer6, dst: v6, bytes: ok, label: "B seq 1" }
    ]))

    const blocks = blocksOf(file)
    expect(blocks.map((block) => block.type)).toEqual([0x0a0d0d0a, 1, 6, 6])
    expect(blocks[0]!.body.getUint32(0, true)).toBe(0x1a2b3c4d)
    expect(blocks[1]!.body.getUint16(0, true)).toBe(101)

    const packets = blocks.slice(2).map(({ body }) => {
      const captured = body.getUint32(12, true)
      expect(body.getUint32(16, true)).toBe(captured)
      return {
        tsUs: body.getUint32(4, true) * 2 ** 32 + body.getUint32(8, true),
        packet: new Uint8Array(body.buffer, body.byteOffset + 20, captured)
      }
    })
    expect(packets.map((one) => one.tsUs)).toEqual([WALL_US + 697, WALL_US + 6892])

    const ip4 = packets[0]!.packet
    expect(ip4[0]).toBe(0x45)
    expect([...ip4.subarray(2, 4)]).toEqual(word16(20 + 8 + invite.length))
    expect(ip4.length).toBe(20 + 8 + invite.length)
    expect(ip4[9]).toBe(17)
    expect(onesSum(ip4.subarray(0, 20))).toBe(0xffff)
    expect([...ip4.subarray(12, 16)]).toEqual([...v4.ip])
    expect([...ip4.subarray(16, 20)]).toEqual([...peer4.ip])
    const udp4 = ip4.subarray(20)
    expect([...udp4.subarray(0, 6)]).toEqual([...word16(5060), ...word16(5080), ...word16(8 + invite.length)])
    expect(udp4.subarray(8)).toEqual(invite)
    expect(onesSum(join(v4.ip, peer4.ip, [0, 17], word16(udp4.length), udp4))).toBe(0xffff)

    const ip6 = packets[1]!.packet
    expect(ip6[0]! >> 4).toBe(6)
    expect([...ip6.subarray(4, 6)]).toEqual(word16(8 + ok.length))
    expect(ip6.length).toBe(40 + 8 + ok.length)
    expect(ip6[6]).toBe(17)
    expect([...ip6.subarray(8, 24)]).toEqual([...peer6.ip])
    expect([...ip6.subarray(24, 40)]).toEqual([...v6.ip])
    const udp6 = ip6.subarray(40)
    expect([...udp6.subarray(0, 4)]).toEqual([...word16(5080), ...word16(5062)])
    expect(udp6.subarray(8)).toEqual(ok)
    expect(onesSum(join(peer6.ip, v6.ip, [0, 0], word16(udp6.length), [0, 0, 0, 17], udp6))).toBe(0xffff)
  })
})
