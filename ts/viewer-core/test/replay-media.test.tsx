import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it } from "vitest"
import { FlowsLadder } from "../src/components/FlowsLadder.tsx"
import { buildFlowsLayout } from "../src/flows/layout.ts"
import { captureMediaSet } from "../src/flows/media-layout.ts"
import { parseFlowsDocument } from "../src/flows/parse.ts"
import { dueUs, replayedOf, replayedStreams, replayPlacement, streamDifference } from "../src/flows/replay-join.ts"
import { readReplayMedia, replayTone, startMs } from "../src/flows/replay-media.ts"
import { REPLAY_SET, replayMediaSet } from "../src/flows/replay-set.ts"
import { mediaDocument } from "./media-fixture.ts"
import {
  ALICE,
  AUTHORED,
  replayPivot,
  replayReport,
  secondCallPivot,
  secondCallReport,
  twoCallDocument
} from "./replay-fixture.ts"

const flows = (value: unknown = mediaDocument()) => {
  const parsed = parseFlowsDocument(value)
  if (!parsed.ok) throw new Error(parsed.reason)
  return parsed.document
}

const report = (value: unknown = replayReport()) => {
  const warnings: string[] = []
  const media = readReplayMedia(value, warnings)
  return { media, warnings }
}

const joined = (value: unknown = replayReport(), pivot: unknown = replayPivot()) => {
  const { media } = report(value)
  if (media === undefined) throw new Error("no report")
  const warnings: string[] = []
  return { streams: replayedStreams(pivot, media, warnings), warnings }
}

/** The fixture's replayed document with its streams changed by `edit`. */
const pivotWith = (edit: (streams: Array<Record<string, unknown>>) => Array<Record<string, unknown>>) => ({
  media: { streams: edit(replayPivot().media.streams.map((one) => ({ ...one }))) }
})

describe("a cell's media.json, read", () => {
  it("reads each stream's figures, bands and instants, the thresholds, the legs and the hops", () => {
    const { media, warnings } = report()
    expect(warnings).toEqual([])
    expect(media?.thresholds).toEqual({ normalUpToMs: 200, failingPastMs: 500 })
    expect(media?.streams.map((one) => [one.stream, one.heard, one.lost, one.firstHeardMs])).toEqual([
      [0, 88, "degraded", 23],
      [3, 0, "normal", undefined]
    ])
    expect(media?.legs[1]?.unplayed[0]?.stream).toBe(2)
    expect(media?.legs[1]?.endedBefore).toEqual([4])
    expect(media?.hops[0]).toMatchObject({ forwarded: 96, notForwarded: 4 })
  })

  it("leaves out a stream lacking a band, with a warning, and reads a report stating no instant", () => {
    const { cut: _cut, ...unbanded } = ALICE
    const { first_sent_ms: _a, first_heard_ms: _b, last_sent_ms: _c, ...older } = AUTHORED
    const { media, warnings } = report(replayReport([unbanded, older]))
    expect(warnings).toEqual(["media.json stream 0: no cut"])
    expect(media?.streams.map((one) => [one.stream, one.firstSentMs])).toEqual([[3, undefined]])
  })

  it("reads a document of another shape as no report, with a warning", () => {
    expect(report([1, 2])).toEqual({ media: undefined, warnings: ["media.json: not an object"] })
    expect(report({ mode: "shape", streams: [] })).toEqual({ media: undefined, warnings: ["media.json: no figures"] })
  })

  it("reads a stream's longest run lost, payload types and events, and a leg's heard events", () => {
    const stated = {
      ...ALICE,
      longest_lost_ms: 60,
      payload_types: [0, 101],
      events: [{ after_due_ms: 220, packets: 8, heard_packets: 5, digit: 1 }, { after_due_ms: 900, packets: 3, heard_packets: 3 }]
    }
    const value = replayReport([stated, AUTHORED])
    const legs = value.figures.legs.map((one, index) =>
      index === 0 ? { ...one, heard_events: [{ digit: 1, ended: true }, { ended: false, unexpected: true }] } : one
    )
    const { media, warnings } = report({ ...value, figures: { ...value.figures, legs } })
    expect(warnings).toEqual([])
    expect(media?.streams[0]).toMatchObject({
      longestLostMs: 60,
      payloadTypes: [0, 101],
      events: [
        { afterDueMs: 220, packets: 8, heardPackets: 5, digit: 1 },
        { afterDueMs: 900, packets: 3, heardPackets: 3, digit: undefined }
      ]
    })
    expect(media?.legs[0]?.heardEvents).toEqual([
      { digit: 1, ended: true, unexpected: false },
      { digit: undefined, ended: false, unexpected: true }
    ])
  })

  it("reads a report stating none of those as one without them, every key absent", () => {
    const { media } = report()
    for (const key of ["longestLostMs", "payloadTypes", "events"]) expect(media?.streams[0]).not.toHaveProperty(key)
    expect(media?.legs[0]).not.toHaveProperty("heardEvents")
  })

  it("leaves out an event or a payload type that does not read, and a zero or malformed longest run", () => {
    const malformed = {
      ...ALICE,
      longest_lost_ms: -20,
      payload_types: ["0", 1.5, 8],
      events: [{ after_due_ms: 220, packets: 8 }, { after_due_ms: 10, packets: 2, heard_packets: 2, digit: "1" }, 7]
    }
    const { media, warnings } = report(replayReport([malformed, { ...AUTHORED, longest_lost_ms: 0, events: {} }]))
    expect(warnings).toEqual([])
    expect(media?.streams[0]).toMatchObject({ payloadTypes: [8], events: [{ afterDueMs: 10, packets: 2, heardPackets: 2, digit: undefined }] })
    expect(media?.streams[0]).not.toHaveProperty("longestLostMs")
    expect(media?.streams[1]).not.toHaveProperty("longestLostMs")
    expect(media?.streams[1]).not.toHaveProperty("events")
  })

  it("reads a report stating no model as judged by packets, and one judged by audio with its playout depth and why a stream is unverified", () => {
    expect(report().media?.judgedBy).toEqual({ by: "packets" })
    expect(report().media?.streams[0]).not.toHaveProperty("unverified")
    const unverified = { ...ALICE, unverified: "leg B's tape dropped 1 packets past its bound" }
    const byAudio = { ...replayReport([unverified]), judged_by: "audio", playout_depth_ms: 120 }
    const { media, warnings } = report(byAudio)
    expect(warnings).toEqual([])
    expect(media?.judgedBy).toEqual({ by: "audio", playoutDepthMs: 120 })
    expect(media?.streams[0]?.unverified).toBe("leg B's tape dropped 1 packets past its bound")
    expect(report({ ...replayReport(), judged_by: "audio" }).media?.judgedBy).toEqual({ by: "audio", playoutDepthMs: undefined })
  })

  it("adds the wait to the cut, and tones a stream by the worse of its bands", () => {
    expect(startMs({ waitedMs: 300, cutMs: 40 })).toBe(340)
    expect(replayTone({ cut: "normal", lost: "degraded" })).toBe("degraded")
    expect(replayTone({ cut: "failing", lost: "normal" })).toBe("failing")
  })
})

describe("the replay joined to the capture", () => {
  it("gives every stream of the replayed document its outcome", () => {
    const { streams, warnings } = joined()
    expect(warnings).toEqual([])
    expect(streams.map((one) => one.outcome.kind)).toEqual(["judged", "reference", "not-played", "judged", "ended-before-due"])
    const notPlayed = streams[2]?.outcome
    expect(notPlayed?.kind === "not-played" && notPlayed.why).toContain("was not negotiated")
  })

  it("finds the replayed stream cut from a captured one through its observed, and none for an authored one", () => {
    const { streams } = joined()
    expect(replayedOf(streams, 0, 1)?.index).toBe(0)
    expect(replayedOf(streams, 0, 3)).toBeUndefined()
    expect(streams[3]?.observed).toBeUndefined()
  })

  it("puts a stream's due instant at its step plus its offset, a negative offset at the step", () => {
    expect(dueUs({ firstUs: 150_000 }, { afterUs: 50_000 })).toBe(150_000)
    expect(dueUs({ firstUs: 60_000 }, { afterUs: -40_000 })).toBe(100_000)
  })

  it("states what differs as figures, and a stream missing on one side", () => {
    const { streams } = joined()
    const capture = flows().groups[0]!.media!.streams
    expect(streamDifference(capture[1], streams[0])).toEqual({
      missing: undefined,
      capturedPackets: 100,
      sent: 100,
      heard: 88,
      heardLessCaptured: -12,
      startMs: 0,
      capturedLost: 4,
      lostMs: 240
    })
    expect(streamDifference(capture[2], streams[2]).missing).toBe("replay")
    expect(streamDifference(undefined, streams[3]).missing).toBe("capture")
    expect(streamDifference(capture[3], undefined)).toMatchObject({ missing: "replay", capturedPackets: 100 })
  })

  it("keeps each stream a report states that the replayed document lacks, with a warning", () => {
    const { streams, warnings } = joined(replayReport([ALICE, { ...AUTHORED, stream: 9 }]))
    expect(streams.map((one) => [one.index, one.leg, one.inDocument, one.outcome.kind])).toEqual([
      [0, "A", true, "judged"],
      [1, "A", true, "reference"],
      [2, "B", true, "not-played"],
      [3, "B", true, "none"],
      [4, "B", true, "ended-before-due"],
      [9, "B", false, "judged"]
    ])
    expect(warnings).toEqual(["media.json stream 9: the replayed document states no stream 9"])
  })

  it("keeps a not-played or ended-before stream the replayed document lacks", () => {
    const { streams, warnings } = joined(replayReport(), pivotWith((all) => all.slice(0, 2)))
    expect(streams.map((one) => [one.index, one.leg, one.inDocument, one.outcome.kind])).toEqual([
      [0, "A", true, "judged"],
      [1, "A", true, "reference"],
      [2, "B", false, "not-played"],
      [3, "B", false, "judged"],
      [4, "B", false, "ended-before-due"]
    ])
    expect(warnings).toEqual([
      "media.json stream 2: the replayed document states no stream 2",
      "media.json stream 3: the replayed document states no stream 3",
      "media.json stream 4: the replayed document states no stream 4"
    ])
  })

  it("keeps every stream of a report whose replayed document states no media, saying so once", () => {
    const { streams, warnings } = joined(replayReport(), { case: { id: "authored" } })
    expect(streams.map((one) => [one.index, one.inDocument, one.outcome.kind])).toEqual([
      [0, false, "judged"],
      [2, false, "not-played"],
      [3, false, "judged"],
      [4, false, "ended-before-due"]
    ])
    expect(warnings).toEqual(["pivot.json: no media streams, so none of the report's 4 streams is joined to the capture"])
  })
})

describe("the replay's streams placed on the page", () => {
  const document = flows()

  it("places each stream cut from a call on the page under its captured stream, the rest apart and why", () => {
    const { streams } = joined()
    const placed = replayPlacement(document, [0, 1], streams)
    expect([...placed.above]).toEqual([0, 1, 2, 4])
    expect(placed.apart.map((one) => [one.replayed.index, one.why])).toEqual([[3, "not in the capture"]])
  })

  it("says why a stream cut from a stream the call lacks, from a call off the page, or twice from one is apart", () => {
    const { streams } = joined(
      replayReport(),
      pivotWith((all) => [
        all[0]!,
        { ...all[1]!, observed: { group: 0, stream: 7 } },
        { ...all[2]!, observed: { group: 1, stream: 0 } },
        all[3]!,
        { ...all[4]!, observed: { group: 0, stream: 1 } }
      ])
    )
    const placed = replayPlacement(document, [0, 1], streams)
    expect([...placed.above]).toEqual([0])
    expect(placed.apart.map((one) => [one.replayed.index, one.why])).toEqual([
      [1, "the capture shows no stream 7 in call 0"],
      [2, "the capture shows no stream 0 in call 1"],
      [3, "not in the capture"],
      [4, "cut from stream 1 of call 0, shown there with stream 0"]
    ])
    const off = replayPlacement(document, [1], joined().streams)
    expect(off.apart.map((one) => [one.replayed.index, one.why])).toEqual([
      [0, "cut from call 0, not on the page"],
      [1, "cut from call 0, not on the page"],
      [2, "cut from call 0, not on the page"],
      [3, "not in the capture"],
      [4, "cut from call 0, not on the page"]
    ])
  })

  it("places a stream the replayed document lacks apart", () => {
    const { streams } = joined(replayReport([ALICE, { ...AUTHORED, stream: 9 }]))
    const placed = replayPlacement(document, [0], streams)
    expect(placed.apart.map((one) => [one.replayed.index, one.why])).toEqual([
      [3, "not in the capture"],
      [9, "the replayed document states no such stream"]
    ])
  })

  it("joins a stream cut from the second call to that call's stream, not to the first's of its index", () => {
    const two = flows(twoCallDocument())
    const { streams } = joined(secondCallReport(), secondCallPivot())
    expect(replayedOf(streams, 1, 1)?.index).toBe(1)
    expect(replayedOf(streams, 0, 1)).toBeUndefined()
    expect([...replayPlacement(two, [0, 1], streams).above]).toEqual([0, 1])
  })
})

describe("the replay's streams on the source ladder", () => {
  const document = flows()
  const { streams } = joined()
  const layout = buildFlowsLayout(document, { media: [captureMediaSet(document), replayMediaSet(document, streams)] })
  const replayRows = layout.media.rows.filter((row) => row.setKey === REPLAY_SET)

  it("draws a judged stream cut from a captured one at its due instant plus the instants the report states", () => {
    expect(replayRows.map((row) => [row.kind, row.atMs])).toEqual([
      ["start", 152],
      ["first-heard", 173],
      ["stop", 2132]
    ])
    expect(replayRows[0]?.sublabel).toBe("replay · leg A · 100 pkt sent")
    expect(replayRows[2]?.sublabel).toBe("88 of 100 heard · lost 240 ms · degraded")
  })

  it("stands it on its captured stream's lanes, its bar beside the captured one in its band's tone", () => {
    const captured = layout.media.rows.find((row) => row.streamId === "capture:g0:s1" && row.kind === "start")
    expect([replayRows[0]?.x1, replayRows[0]?.x2]).toEqual([captured?.x1, captured?.x2])
    const bar = layout.media.bars.find((one) => one.setKey === REPLAY_SET)
    expect(bar).toMatchObject({ streamId: "replay:g0:s1", tone: "degraded" })
  })

  it("draws no row for an authored stream, a stream not played, or a report stating no instant", () => {
    expect(new Set(replayRows.map((row) => row.streamId))).toEqual(new Set(["replay:g0:s1"]))
    const { first_sent_ms: _a, first_heard_ms: _b, last_sent_ms: _c, ...older } = ALICE
    const quiet = joined(replayReport([older])).streams
    expect(replayMediaSet(document, quiet).streams[0]?.drawn?.events).toEqual([])
    const bare = buildFlowsLayout(document, { media: [captureMediaSet(document), replayMediaSet(document, quiet)] })
    expect(bare.media.rows.filter((row) => row.setKey === REPLAY_SET)).toEqual([])
  })

  it("draws a stream that never played at its due instant", () => {
    const never = joined(replayReport([{ ...ALICE, played: false, waited_ms: 700, cut: "failing" }])).streams
    const rows = buildFlowsLayout(document, { media: [replayMediaSet(document, never)] }).media.rows
    expect(rows.map((row) => [row.kind, row.atMs, row.label])).toEqual([["unplayed", 150, "never played"]])
    expect(rows[0]?.tone).toBe("failing")
  })

  it("renders the replay's rows and bar under a class of their own, toned by band, naming no colour", () => {
    const markup = renderToStaticMarkup(<FlowsLadder layout={layout} />)
    expect(markup).toContain("fv-media-row fv-media-start fv-media fv-media-set-replay fv-media-degraded")
    expect(markup).toContain("fv-media-bar fv-media fv-media-set-replay fv-media-degraded")
    expect(markup).not.toMatch(/#[0-9a-fA-F]{3,8}\b|rgba?\(|hsl\(/)
  })
})

describe("the replay of the second call on the source ladder", () => {
  const document = flows(twoCallDocument())
  const { streams } = joined(secondCallReport(), secondCallPivot())
  const layout = buildFlowsLayout(document, { media: [captureMediaSet(document), replayMediaSet(document, streams)] })

  it("draws it on the second call's stream, at that call's due instant", () => {
    const rows = layout.media.rows.filter((row) => row.setKey === REPLAY_SET)
    expect(new Set(rows.map((row) => row.streamId))).toEqual(new Set(["replay:g1:s1"]))
    const captured = layout.media.rows.find((row) => row.streamId === "capture:g1:s1" && row.kind === "start")
    expect(rows.find((row) => row.kind === "start")?.atMs).toBe(captured?.atMs)
    expect(rows.find((row) => row.kind === "first-heard")?.atMs).toBe((captured?.atMs ?? 0) + 1)
  })

  it("draws one stream where two of the replayed document were cut from one captured stream", () => {
    const twice = joined(
      replayReport([ALICE, { ...ALICE, stream: 4, from_leg: "B" }]),
      pivotWith((all) => all.map((one, index) => (index === 4 ? { ...one, observed: { group: 0, stream: 1 } } : one)))
    ).streams
    const drawn = replayMediaSet(flows(), twice).streams
    expect(drawn.map((one) => [one.group, one.stream.index])).toEqual([[0, 1]])
  })
})
