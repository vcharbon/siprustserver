/**
 * A run's kept audio on its clock and the playback cursor on its ladder: a
 * stream's file stands at its due instant (its start step's first recorded
 * row plus its offset) plus `starts_after_due_ms`, for its samples at its
 * rate; the cursor's height interpolates between the rows' instants, held at
 * the first and the last row past either end.
 */
import { describe, expect, it } from "vitest"
import { replayedStreams } from "../src/flows/replay-join.ts"
import { readReplayMedia } from "../src/flows/replay-media.ts"
import { isMessageEvent, type LadderLayout } from "../src/layout/model.ts"
import { streamAudioPlaces } from "../src/recording/audio.ts"
import { eventAtUs, yAtUs } from "../src/recording/cursor.ts"
import { buildRecordingLayout } from "../src/recording/layout.ts"
import { parseRecording } from "../src/recording/parse.ts"
import { ALICE_TALKS, BOB_NEVER, BOB_TALKS, runDocument, runPivotMedia, runRecording, runReport } from "./run-media-fixture.ts"

const kept = (stream: number, startsAfterDueMs: number, samples: number) => ({
  file: `media/stream-${stream}.wav`,
  starts_after_due_ms: startsAfterDueMs,
  samples,
  rate: 8000
})

/** Alice's stream kept for 1 s from 1 ms after its due instant, Bob's for 0.5 s from 2 ms after his; the stream never played keeps none. */
const KEPT_REPORT = runReport([
  { ...ALICE_TALKS, audio: kept(0, 1, 8000) },
  { ...BOB_TALKS, audio: kept(2, 2, 4000) },
  BOB_NEVER
])

const streamsOf = (report: unknown, pivotMedia: unknown = runPivotMedia()) => {
  const warnings: string[] = []
  const media = readReplayMedia(report, warnings)
  if (media === undefined) throw new Error(warnings.join("; "))
  return replayedStreams({ media: pivotMedia }, media, warnings)
}

const messages = () => parseRecording(runRecording()).messages

const layoutOf = (report: unknown = KEPT_REPORT): LadderLayout =>
  buildRecordingLayout(parseRecording(runRecording()), { document: runDocument(), title: "run", media: streamsOf(report) })

describe("a stream's kept file on the run's clock", () => {
  it("stands at its due instant plus its offset, for its samples at its rate", () => {
    expect(streamAudioPlaces(messages(), streamsOf(KEPT_REPORT))).toEqual([
      { stream: 0, fromLeg: "A", toLeg: "B", file: "media/stream-0.wav", fromUs: 21_000 + 20_000 + 1_000, toUs: 42_000 + 1_000_000 },
      { stream: 2, fromLeg: "B", toLeg: "A", file: "media/stream-2.wav", fromUs: 22_000 + 20_000 + 2_000, toUs: 44_000 + 500_000 }
    ])
  })

  it("has no place where the report names no file, or no row records the stream's start step", () => {
    expect(streamAudioPlaces(messages(), streamsOf(runReport()))).toEqual([])
    const noStep = runPivotMedia()
    noStep.streams[0] = { leg: "A", sender: "peer", start: { step: "s99", after_us: 20_000 } }
    expect(streamAudioPlaces(messages(), streamsOf(KEPT_REPORT, noStep)).map((place) => place.stream)).toEqual([2])
  })

  it("reads no file from an audio entry lacking a field or stating no samples", () => {
    const torn = runReport([
      { ...ALICE_TALKS, audio: { file: "media/stream-0.wav", starts_after_due_ms: 1, rate: 8000 } },
      { ...BOB_TALKS, audio: kept(2, 2, 0) }
    ])
    const warnings: string[] = []
    const media = readReplayMedia(torn, warnings)
    expect(media?.streams.map((stream) => "audio" in stream)).toEqual([false, false])
    expect(warnings).toEqual([])
    expect(readReplayMedia(runReport(), [])?.streams.some((stream) => "audio" in stream)).toBe(false)
  })
})

describe("the playback cursor", () => {
  const layout = layoutOf()
  const rowAt = (step: string) => {
    const found = layout.events.filter(isMessageEvent).find((event) =>
      event.decorations.some((decoration) => decoration.kind === "step" && decoration.id === step)
    )
    if (found === undefined) throw new Error(`no row of ${step}`)
    return found
  }

  it("stands on a row at its instant and between two rows in proportion to the time between them", () => {
    expect(yAtUs(layout, 21_000)).toBe(rowAt("s4").y)
    expect(eventAtUs(rowAt("s5"))).toBe(21_500)
    expect(yAtUs(layout, 21_100)).toBeCloseTo(rowAt("s4").y + (rowAt("s5").y - rowAt("s4").y) * 0.2, 6)
  })

  it("counts the streams' rows among the instants it moves between", () => {
    const start = layout.media?.rows.find((row) => row.id === "run:s0:start")
    if (start === undefined) throw new Error("no start row of stream 0")
    expect(start.atMs).toBe(42)
    expect(yAtUs(layout, 42_000)).toBe(start.y)
    expect(yAtUs(layout, 32_000)).toBeCloseTo((rowAt("s6").y + start.y) / 2, 6)
  })

  it("reaches the first of several rows of one instant and leaves from the last of them", () => {
    const at44 = (layout.media?.rows ?? []).filter((row) => row.atMs === 44).map((row) => row.y)
    expect(at44.length).toBe(2)
    expect(yAtUs(layout, 44_000)).toBe(Math.min(...at44))
    const after = yAtUs(layout, 44_001) ?? 0
    expect(after).toBeGreaterThan(Math.max(...at44))
  })

  it("never moves back up the ladder where a row below states an earlier instant than a row above it", () => {
    const rowAtUs = (y: number, atUs: number) => ({ ...rowAt("s1"), y, decorations: [{ kind: "observed" as const, atUs }] })
    const crossed: LadderLayout = { ...layout, events: [rowAtUs(100, 10_000), rowAtUs(200, 5_000), rowAtUs(300, 20_000)], media: undefined }
    expect(yAtUs(crossed, 15_000)).toBe(250)
    const ys = Array.from({ length: 26 }, (_, ms) => yAtUs(crossed, ms * 1_000) ?? 0)
    expect(ys).toEqual([...ys].sort((a, b) => a - b))
  })

  it("holds at the first row before it and at the last row after it, and stands nowhere on a ladder of no instant", () => {
    const ys = [...layout.events.map((event) => event.y), ...(layout.media?.rows ?? []).map((row) => row.y)]
    expect(yAtUs(layout, -5_000)).toBe(rowAt("s1").y)
    expect(yAtUs(layout, 10_000_000)).toBe(Math.max(...ys))
    expect(yAtUs(buildRecordingLayout(parseRecording({})), 0)).toBeUndefined()
  })
})
