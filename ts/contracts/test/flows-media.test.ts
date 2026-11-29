/**
 * A call's media in the flows document. `anchored-media.flows.json` is what
 * `sip_pcap::emit::flows_to_doc` wrote for the anchored call of
 * `crates/media-anchor/tests/it/capture.rs`, alice's numbering jumped: four
 * streams through the relay, a telephone event, RTCP, a hold's gap, and her
 * stream unfit. A decode keeps every key the mirror names and drops the rest,
 * so a key the mirror misspells is missing from the decoded value.
 */
import { describe, expect, it } from "vitest"
import { decodeFlowsSync } from "../src/flows.js"
import { LOCAL_FIXTURES, readJson } from "./fixtures.js"

interface Raw {
  readonly groups: ReadonlyArray<{ readonly media?: unknown }>
}

const raw = readJson(LOCAL_FIXTURES, "anchored-media.flows.json") as Raw
const doc = decodeFlowsSync(raw)
const media = doc.groups[0]!.media!

describe("the media the extractor wrote", () => {
  it("decodes to the very value written, every key kept", () => {
    expect(media).toEqual(raw.groups[0]!.media)
  })

  it("reads each stream's attachment, figures and verdict", () => {
    expect(media.streams!.length).toBe(4)
    const alices = media.streams![0]!
    expect([alices.leg, alices.hop, alices.author, alices.announced_by]).toEqual([0, 0, "callee", "both"])
    expect(alices.payload_types.map((p) => p.pt)).toEqual([8, 101])
    expect(alices.telephone_events).toEqual([{ timestamp: 2417257855, at_us: 530000, packets: 7 }])
    expect(alices.rtcp).toEqual({ packets: 4, types: [200, 202, 203], interval_us_p50: 1000000 })
    expect(alices.screening).toEqual({ fitness: "unfit", pass_through: "applied", kinds: { "media-sequence/jump": 1 } })
    const held = media.streams!.filter((s) => (s.gaps ?? []).some((g) => g.silent_ms >= 800))
    expect(held.map((s) => s.leg).sort()).toEqual([0, 1])
  })

  it("reads the call's verdict", () => {
    expect(media.screening).toEqual({
      signalled: "read",
      fit: 3,
      fit_with_notes: 0,
      unfit: 1,
      kinds: { "media-sequence/jump": 1 }
    })
  })
})

describe("the media keys the example leaves out", () => {
  const stream = {
    leg: 0,
    hop: 1,
    announced_by: "source",
    src: "[2001:db8::1]:4000",
    dst: "192.0.2.1:4002",
    ssrc: 7,
    packets: 1,
    first_us: -20,
    last_us: -20,
    payload_types: [{ pt: 0, packets: 1, first_us: -20, last_us: -20 }],
    sequence: { lost: 0, reordered: 0 },
    capture_dups: 2,
    ssrc_change: 6,
    rtcp: { packets: 1, types: [201] },
    screening: { fitness: "fit_with_notes", pass_through: "no_pair", start_unseen: true, kinds: { "media-rtcp/x": 1 } }
  }
  const call = {
    streams: [stream],
    screening: { signalled: "start_unseen", fit: 0, fit_with_notes: 1, unfit: 0, elsewhere: { "media-wire/unreadable": 3 } },
    rtcp_without_stream: 4,
    unreadable: 3
  }
  const group = (media: unknown) => ({ ...raw, groups: [{ legs: [0, 1], evidence: [], media }] })

  it("decodes a stream with no author, no intervals, its copies, the SSRC it took over from and its start unseen", () => {
    expect(decodeFlowsSync(group(call)).groups[0]!.media).toEqual(call)
  })

  it("decodes a call with no stream", () => {
    const silent = { screening: { signalled: "none", fit: 0, fit_with_notes: 0, unfit: 0 }, unreadable: 1 }
    expect(decodeFlowsSync(group(silent)).groups[0]!.media).toEqual(silent)
  })

  it("refuses a verdict the rules do not give", () => {
    const odd = { ...call, streams: [{ ...stream, screening: { ...stream.screening, fitness: "fine" } }] }
    expect(() => decodeFlowsSync(group(odd))).toThrow()
  })

  it("refuses a negotiation the reader does not state", () => {
    const claimed = { ...call, screening: { ...call.screening, signalled: true } }
    expect(() => decodeFlowsSync(group(claimed))).toThrow()
  })
})
