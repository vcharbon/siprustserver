/**
 * A run's recording placed on sockets: every leg's lines in time order (a tie
 * by leg name), an `out` line from the leg to the route target, an `in` line
 * back; each leg on a socket of its own, never one with port 0, from its
 * endpoint's bound address, its first request's Via, or a synthesized one.
 */
import { Bundle } from "@sip/contracts"
import { describe, expect, it } from "vitest"
import type { Pcapng } from "../src/pcapng.ts"
import { RecordedDatagrams } from "../src/recorded-datagrams.ts"

const line = (seq: number, dir: "out" | "in", at_us: number, raw: string) =>
  Bundle.decodeRecordedMessageSync({ seq, dir, at_us, raw })

const request = (method: string, via: string) =>
  `${method} sip:555@example.invalid SIP/2.0\r\nVia: SIP/2.0/UDP ${via};branch=z9hG4bK-${method}\r\nCSeq: 1 ${method}\r\n\r\n`

const response = (status: string, via: string) =>
  `SIP/2.0 ${status}\r\nVia: SIP/2.0/UDP ${via};branch=z9hG4bK-peer\r\nCSeq: 1 INVITE\r\n\r\n`

/** A socket as `a.b.c.d:port` or `[w:w:w:w:w:w:w:w]:port`, IPv6 words uncompressed. */
const text = (socket: Pcapng.Socket): string => {
  if (socket.ip.length === 4) return `${socket.ip.join(".")}:${socket.port}`
  const words = Array.from({ length: 8 }, (_, at) => ((socket.ip[2 * at]! << 8) | socket.ip[2 * at + 1]!).toString(16))
  return `[${words.join(":")}]:${socket.port}`
}

const flow = (datagrams: ReadonlyArray<Pcapng.Datagram>) =>
  datagrams.map((one) => `${one.label} ${text(one.src)} > ${text(one.dst)} @${one.tsUs}`)

describe("the datagrams of a run's recording", () => {
  it("merges two legs sharing one endpoint in time order, the second leg on a socket of its own", () => {
    const legs = new Map([
      ["B", [
        line(1, "in", 2_000, request("INVITE", "192.0.2.20:5080")),
        line(2, "out", 3_000, response("200 OK", "192.0.2.20:5080")),
        line(3, "out", 9_000, request("BYE", "192.0.2.10:5070"))
      ]],
      ["A", [
        line(1, "out", 1_000, request("INVITE", "192.0.2.10:5070")),
        line(2, "in", 3_000, response("200 OK", "192.0.2.10:5070"))
      ]]
    ])
    const datagrams = RecordedDatagrams.datagramsOf({
      legs,
      config: { route_target: "192.0.2.20:5080", endpoint_addresses: { ep0: "192.0.2.10:5060" } },
      timing: { wall_started_at_ms: 1_797_105_592_150 },
      endpointOfLeg: new Map([["A", "ep0"], ["B", "ep0"]])
    })
    expect(flow(datagrams)).toEqual([
      "A seq 1 192.0.2.10:5070 > 192.0.2.20:5080 @1797105592151000",
      "B seq 1 192.0.2.20:5080 > 192.0.2.1:5060 @1797105592152000",
      "A seq 2 192.0.2.20:5080 > 192.0.2.10:5070 @1797105592153000",
      "B seq 2 192.0.2.1:5060 > 192.0.2.20:5080 @1797105592153000",
      "B seq 3 192.0.2.1:5060 > 192.0.2.20:5080 @1797105592159000"
    ])
    expect(new TextDecoder().decode(datagrams[0]!.bytes)).toBe(request("INVITE", "192.0.2.10:5070"))
  })

  it("places IPv6 legs: a bound port, a portless Via where the bound port is 0, a loopback leg with no request synthesized", () => {
    const legs = new Map([
      ["A", [line(1, "out", 10, request("INVITE", "[2001:db8::10]"))]],
      ["B", [line(1, "out", 20, request("OPTIONS", "[2001:db8::99]:5070"))]],
      ["C", [
        line(1, "in", 30, request("OPTIONS", "[2001:db8::20]:5080")),
        line(2, "out", 40, response("200 OK", "[2001:db8::20]:5080"))
      ]]
    ])
    const datagrams = RecordedDatagrams.datagramsOf({
      legs,
      config: {
        route_target: "[2001:db8::20]:5080",
        endpoint_addresses: { ep0: "[2001:db8::10]:0", ep1: "[2001:db8::11]:5062", ep2: "[::1]:0" }
      },
      timing: undefined,
      endpointOfLeg: new Map([["A", "ep0"], ["B", "ep1"], ["C", "ep2"]])
    })
    expect(flow(datagrams)).toEqual([
      "A seq 1 [2001:db8:0:0:0:0:0:10]:5060 > [2001:db8:0:0:0:0:0:20]:5080 @10",
      "B seq 1 [2001:db8:0:0:0:0:0:11]:5062 > [2001:db8:0:0:0:0:0:20]:5080 @20",
      "C seq 1 [2001:db8:0:0:0:0:0:20]:5080 > [0:0:0:0:0:0:0:1]:5060 @30",
      "C seq 2 [0:0:0:0:0:0:0:1]:5060 > [2001:db8:0:0:0:0:0:20]:5080 @40"
    ])
  })

  it("seats a leg alone on its endpoint at its bound socket before any is synthesized, and reads no sent-by off a response", () => {
    const legs = new Map([
      ["A", [
        line(1, "in", 10, request("INVITE", "192.0.2.30:5070")),
        line(2, "out", 20, response("100 Trying", "192.0.2.30:5070"))
      ]],
      ["B", [
        line(1, "in", 30, request("OPTIONS", "127.0.0.1:5080")),
        line(2, "out", 40, response("200 OK", "127.0.0.1:5080"))
      ]],
      ["C", [line(1, "out", 50, request("INVITE", "127.0.0.1:5061"))]]
    ])
    const datagrams = RecordedDatagrams.datagramsOf({
      legs,
      config: { route_target: "127.0.0.1:5080", endpoint_addresses: { ep0: "127.0.0.1:5060", ep1: "127.0.0.1:5061" } },
      timing: undefined,
      endpointOfLeg: new Map([["A", "ep0"], ["B", "ep0"], ["C", "ep1"]])
    })
    expect(flow(datagrams)).toEqual([
      "A seq 1 127.0.0.1:5080 > 127.0.0.1:5060 @10",
      "A seq 2 127.0.0.1:5060 > 127.0.0.1:5080 @20",
      "B seq 1 127.0.0.1:5080 > 127.0.0.1:5062 @30",
      "B seq 2 127.0.0.1:5062 > 127.0.0.1:5080 @40",
      "C seq 1 127.0.0.1:5061 > 127.0.0.1:5080 @50"
    ])
  })
})
