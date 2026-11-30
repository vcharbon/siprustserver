import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it } from "vitest"
import { FlowsLadder } from "../src/components/FlowsLadder.tsx"
import { buildFlowsLayout } from "../src/flows/layout.ts"
import { captureMediaSet } from "../src/flows/media-layout.ts"
import { parseFlowsDocument } from "../src/flows/parse.ts"
import { dueUs, replayedOf, replayedStreams, streamDifference } from "../src/flows/replay-join.ts"
import { readReplayMedia, replayTone, startMs } from "../src/flows/replay-media.ts"
import { REPLAY_SET, replayMediaSet } from "../src/flows/replay-set.ts"
import { mediaDocument } from "./media-fixture.ts"
import { ALICE, AUTHORED, replayPivot, replayReport } from "./replay-fixture.ts"

const flows = () => {
  const parsed = parseFlowsDocument(mediaDocument())
  if (!parsed.ok) throw new Error(parsed.reason)
  return parsed.document
}

const report = (value: unknown = replayReport()) => {
  const warnings: string[] = []
  const media = readReplayMedia(value, warnings)
  return { media, warnings }
}

const joined = (value: unknown = replayReport()) => {
  const { media } = report(value)
  if (media === undefined) throw new Error("no report")
  const warnings: string[] = []
  return { streams: replayedStreams(replayPivot(), media, warnings), warnings }
}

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

  it("adds the wait to the cut, and names a stream heard by no one unheard", () => {
    expect(startMs({ waitedMs: 300, cutMs: 40 })).toBe(340)
    expect(replayTone({ cut: "normal", lost: "degraded", unheard: false })).toBe("degraded")
    expect(replayTone({ cut: "failing", lost: "normal", unheard: true })).toBe("unheard")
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
