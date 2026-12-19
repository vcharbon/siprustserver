/**
 * A case's `media`, read off the flows document's: the anchored call of
 * `crates/media-anchor/tests/it/capture.rs` as the extractor wrote it
 * (`contracts/test/fixtures/anchored-media.flows.json`), alice calling on
 * leg 0 through the relay that dials bob on leg 1. Its four streams sit on the
 * case's two legs, two sent by the actors, two by the system under test, each
 * timed from its leg's signalling, with no address in them.
 */
import * as path from "node:path"
import * as fs from "node:fs"
import { Flows, Pivot } from "@sip/contracts"
import { describe, expect, it } from "vitest"
import { assemble } from "../src/assemble.js"
import { caseMedia, MEDIA_OFF_THE_CUT, type MediaVantage, type TimedStep } from "../src/case-media.js"
import { cancelRaceFlows, derivesOnePrefix, plan, sutSet } from "./fixtures.js"
import { policyWith } from "../src/policy.js"

const here = path.dirname(new URL(import.meta.url).pathname)
const FIXTURE = path.resolve(here, "../../contracts/test/fixtures/anchored-media.flows.json")

const anchored = (): Flows.FlowsDoc => Flows.decodeFlowsSync(JSON.parse(fs.readFileSync(FIXTURE, "utf8")))

const VANTAGES: ReadonlyArray<MediaVantage> = [
  { origLeg: 0, hop: 0, pivotLeg: "A", kind: "uac" },
  { origLeg: 1, hop: 0, pivotLeg: "B", kind: "uas" }
]

/** One step per captured message, `A3` the fourth of leg 0, on the axis of the capture's first message. */
const stepsOf = (flows: Flows.FlowsDoc, t0_us: number): Array<TimedStep> =>
  flows.legs.flatMap((leg, l) =>
    leg.msgs.map((m, msg) => ({
      id: `${VANTAGES[l]!.pivotLeg}${msg}`,
      leg: VANTAGES[l]!.pivotLeg,
      observed: { leg: l, msg, at_us: m.ts_us - t0_us }
    }))
  )

const media = (flows: Flows.FlowsDoc, vantages = VANTAGES) =>
  caseMedia({ flows, groups: [0], vantages, steps: stepsOf(flows, 0), t0_us: 0 })

describe("the anchored call's streams on the case's legs", () => {
  const out = media(anchored())
  const streams = out.media!.streams

  it("places each on the leg of its vantage, sent by the actor or by the system under test", () => {
    expect(streams.map((s) => [s.leg, s.sender, s.observed?.stream])).toEqual([
      ["A", "peer", 0],
      ["B", "peer", 1],
      ["B", "sut", 2],
      ["A", "sut", 3]
    ])
    expect(out.flags).toEqual([])
  })

  it("times each from the latest step of its leg at or before its first packet", () => {
    expect(streams.map((s) => s.start)).toEqual([
      { step: "A4", after_us: 2_000 },
      { step: "B3", after_us: 1_000 },
      { step: "B3", after_us: 2_000 },
      { step: "A4", after_us: 3_000 }
    ])
  })

  it("keeps alice's shape: her payload types, her event, her marker and her reports, after her first packet", () => {
    expect(streams[0]).toEqual({
      leg: "A",
      sender: "peer",
      observed: { group: 0, stream: 0 },
      ssrc: 2429149038,
      start: { step: "A4", after_us: 2_000 },
      span_us: 2_140_000,
      packets: 107,
      payload_types: [
        { pt: 8, packets: 100, from_us: 0, until_us: 2_140_000 },
        { pt: 101, packets: 7, from_us: 520_000, until_us: 640_000 }
      ],
      interval_us_p50: 20_000,
      timestamp_step: 160,
      talkspurts: [{ from_us: 0, until_us: 2_140_000 }],
      markers_us: [660_000],
      telephone_events: [{ at_us: 520_000, packets: 7 }],
      rtcp: { packets: 4, interval_us_p50: 1_000_000 }
    })
  })

  it("splits bob's stream at his hold into two talkspurts", () => {
    expect(streams[1]!.talkspurts).toEqual([
      { from_us: 0, until_us: 480_000 },
      { from_us: 1_412_000, until_us: 1_892_000 }
    ])
  })

  it("names no address of the capture: its only texts are leg, sender and step ids", () => {
    const texts = new Set<string>()
    JSON.stringify(out.media, (_, value: unknown) => {
      if (typeof value === "string") texts.add(value)
      return value
    })
    expect([...texts].sort()).toEqual(["A", "A4", "B", "B3", "peer", "sut"])
  })
})

describe("the instants a stream is read at", () => {
  it("are the capture's, whatever instant its group counts from", () => {
    const shifted = anchored()
    const moved = 250_000
    const group = shifted.groups[0]!
    const streams = group.media!.streams!.map((s) => ({
      ...s,
      first_us: s.first_us - moved,
      last_us: s.last_us - moved,
      payload_types: s.payload_types.map((p) => ({ ...p, first_us: p.first_us - moved, last_us: p.last_us - moved })),
      ...(s.markers_us ? { markers_us: s.markers_us.map((m) => m - moved) } : {}),
      ...(s.telephone_events ? { telephone_events: s.telephone_events.map((e) => ({ ...e, at_us: e.at_us - moved })) } : {}),
      ...(s.gaps ? { gaps: s.gaps.map((g) => ({ ...g, at_us: g.at_us - moved })) } : {})
    }))
    const doc = { ...shifted, groups: [{ ...group, t0_us: group.t0_us + moved, media: { ...group.media!, streams } }] }
    expect(media(doc)).toEqual(media(anchored()))
  })

  it("are the steps' own, whatever epoch instant the steps count from", () => {
    const epoch = 1_764_000_000_000_000
    const doc = anchored()
    const legs = doc.legs.map((l) => ({ ...l, msgs: l.msgs.map((m) => ({ ...m, ts_us: m.ts_us + epoch })) }))
    const groups = doc.groups.map((g) => ({ ...g, t0_us: g.t0_us + epoch }))
    const late = { ...doc, legs, groups }
    const out = caseMedia({ flows: late, groups: [0], vantages: VANTAGES, steps: stepsOf(late, epoch), t0_us: epoch })
    expect(out).toEqual(media(anchored()))
  })
})

describe("a stream that took over its path from another SSRC", () => {
  it("names the SSRC it replaces", () => {
    const doc = anchored()
    const group = doc.groups[0]!
    const streams = group.media!.streams!.map((s, i) => (i === 3 ? { ...s, ssrc_change: 0x5eed } : s))
    const out = media({ ...doc, groups: [{ ...group, media: { ...group.media!, streams } }] })
    expect(out.media!.streams.map((s) => s.replaces_ssrc)).toEqual([undefined, undefined, undefined, 0x5eed])
  })
})

describe("a stream the case does not place", () => {
  const altered = (change: (s: Flows.Media.Stream) => Flows.Media.Stream): Flows.FlowsDoc => {
    const doc = anchored()
    const group = doc.groups[0]!
    const streams = group.media!.streams!.map((s, i) => (i === 0 ? change(s) : s))
    return { ...doc, groups: [{ ...group, media: { ...group.media!, streams } }] }
  }

  it("is flagged where it sits when its hop is no vantage of the case", () => {
    const out = media(altered((s) => ({ ...s, hop: 1 })))
    expect(out.media!.streams.map((s) => s.observed?.stream)).toEqual([1, 2, 3])
    expect(out.flags).toEqual([
      expect.objectContaining({ kind: MEDIA_OFF_THE_CUT, detail: expect.stringContaining("group 0 stream 0 (leg 0 hop 1)") })
    ])
  })

  it("is flagged when the end that stated it is not seen", () => {
    const out = media(altered(({ author: _, ...s }) => s))
    expect(out.media!.streams.length).toBe(3)
    expect(out.flags.map((f) => f.kind)).toEqual([MEDIA_OFF_THE_CUT])
  })

  it("leaves the case without media when none sits on a leg", () => {
    const out = media(anchored(), [])
    expect(out.media).toBeUndefined()
    expect(out.flags[0]!.detail).toMatch(/^4 stream\(s\)/)
  })
})

describe("the sender of a stream only its source's description states", () => {
  it("is the end that stated it", () => {
    const doc = anchored()
    const group = doc.groups[0]!
    const streams = group.media!.streams!.map((s, i) => (i === 0 ? { ...s, announced_by: "source" as const } : s))
    const out = media({ ...doc, groups: [{ ...group, media: { ...group.media!, streams } }] })
    expect(out.media!.streams[0]!.sender).toBe("sut")
  })
})

describe("an assembled case", () => {
  it("carries its call groups' media and round-trips through the pivot contract", () => {
    const flows = cancelRaceFlows()
    const media = anchored().groups[0]!.media!
    const groups = flows.groups.map((g, i) => (i === 0 ? { ...g, media } : g))
    const { pivot } = assemble({
      flows: { ...flows, groups },
      capture: "race.pcap",
      spec: { id: "race-1", uac: { leg: 0, hop: 0 }, uas: [{ leg: 1, hop: 0 }], defects: [], cutLegs: [0, 1] },
      sut: sutSet(),
      plan: plan(),
      policy: policyWith({ derives: derivesOnePrefix })
    })
    const legs = pivot.legs.map((l) => l.id)
    expect(pivot.media!.streams.map((s) => [s.leg, s.sender])).toEqual([
      [legs[0], "peer"],
      [legs[1], "peer"],
      [legs[1], "sut"],
      [legs[0], "sut"]
    ])
    expect(Pivot.decodePivotSync(JSON.parse(Pivot.emitPivot(pivot)) as unknown)).toEqual(pivot)
  })
})
