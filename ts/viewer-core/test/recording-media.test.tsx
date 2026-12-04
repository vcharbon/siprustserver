import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it } from "vitest"
import { Ladder } from "../src/components/Ladder.tsx"
import { replayedStreams } from "../src/flows/replay-join.ts"
import { readReplayMedia } from "../src/flows/replay-media.ts"
import { isMessageEvent, type LadderLayout, type MessageEvent } from "../src/layout/model.ts"
import { ladderToText } from "../src/text/ladder-text.ts"
import { buildRecordingLayout } from "../src/recording/layout.ts"
import { parseRecording } from "../src/recording/parse.ts"
import {
  ALICE_TALKS,
  BOB_NEVER,
  BOB_TALKS,
  runDocument,
  runPivotMedia,
  runRecording,
  runReport,
  runStream
} from "./run-media-fixture.ts"

/** The report joined to the document's streams, as a page reads a bundle. */
const streams = (report: unknown = runReport(), pivotMedia: unknown = runPivotMedia()) => {
  const warnings: string[] = []
  const media = readReplayMedia(report, warnings)
  if (media === undefined) throw new Error(warnings.join("; "))
  return replayedStreams({ media: pivotMedia }, media, warnings)
}

const layoutOf = (
  media = streams(),
  recording: Record<string, string> = runRecording()
): LadderLayout => buildRecordingLayout(parseRecording(recording), { document: runDocument(), title: "run", media })

const messageAt = (layout: LadderLayout, step: string): MessageEvent => {
  const found = layout.events.filter(isMessageEvent).find((event) =>
    event.decorations.some((decoration) => decoration.kind === "step" && decoration.id === step)
  )
  if (found === undefined) throw new Error(`no row of ${step}`)
  return found
}

/** Each slot of the ladder, top to bottom: a message by its step, a stream's row by its id. */
const slots = (layout: LadderLayout): readonly string[] =>
  [
    ...layout.events.filter(isMessageEvent).map((event) => ({
      y: event.y,
      name: event.decorations.find((decoration) => decoration.kind === "step")?.id ?? event.id
    })),
    ...(layout.media?.rows ?? []).map((row) => ({ y: row.y, name: row.id }))
  ].sort((left, right) => left.y - right.y).map((slot) => slot.name)

describe("a run's streams on its ladder", () => {
  const layout = layoutOf()

  it("stands each row among the messages at its stream's due instant plus the report's instant, after the 200 and before the BYE", () => {
    expect(slots(layout)).toEqual([
      "s1",
      "s2",
      "s3",
      "s4",
      "s5",
      "s6",
      "run:s0:start",
      "run:s2:start",
      "run:s0:first-heard",
      "run:s2:first-heard",
      "run:s2:stop",
      "run:s0:stop",
      "s7",
      "s8",
      "s9",
      "run:s3:unplayed",
      "s10"
    ])
    expect(layout.media?.rows.map((row) => [row.id, row.atMs])).toEqual([
      ["run:s0:start", 42],
      ["run:s2:start", 44],
      ["run:s0:first-heard", 44],
      ["run:s2:first-heard", 267],
      ["run:s2:stop", 622],
      ["run:s0:stop", 623],
      ["run:s3:unplayed", 701.5]
    ])
    expect(layout.warnings).toEqual([])
  })

  it("draws a start and a stop from the sender's lane to the system's, a hearing from the system's to the listener's", () => {
    const [alice, sut, bob] = layout.lifelines.map((lifeline) => lifeline.x)
    const lanes = (id: string) => {
      const row = layout.media?.rows.find((one) => one.id === id)
      return [row?.x1, row?.x2]
    }
    expect(lanes("run:s0:start")).toEqual([alice, sut])
    expect(lanes("run:s0:first-heard")).toEqual([sut, bob])
    expect(lanes("run:s0:stop")).toEqual([alice, sut])
    expect(lanes("run:s2:start")).toEqual([bob, sut])
    expect(lanes("run:s2:first-heard")).toEqual([sut, alice])
    expect(lanes("run:s3:unplayed")).toEqual([bob, sut])
  })

  it("keeps each message's ordinal and moves it down by the rows above it", () => {
    const plain = buildRecordingLayout(parseRecording(runRecording()), { document: runDocument(), title: "run" })
    expect(layout.events.map((event) => event.row)).toEqual(plain.events.map((event) => event.row))
    expect(messageAt(layout, "s4").y).toBe(messageAt(plain, "s4").y)
    expect(messageAt(layout, "s7").y - messageAt(plain, "s7").y).toBe(6 * layout.options.rowHeight)
    expect(layout.height - plain.height).toBe(7 * layout.options.rowHeight)
    expect(ladderToText(layout)).toBe(ladderToText(plain))
  })

  it("labels each row with the stream's figures", () => {
    const row = (id: string) => layout.media?.rows.find((one) => one.id === id)
    expect(row("run:s0:start")).toMatchObject({ label: "RTP start", sublabel: "stream 0 · leg A → B · 30 pkt sent" })
    expect(row("run:s0:first-heard")).toMatchObject({ label: "first heard", sublabel: "cut 0 ms · missed 0 ms · normal" })
    expect(row("run:s0:stop")).toMatchObject({
      label: "RTP stop",
      sublabel: "30 pkt sent · 28 of 30 heard · lost 40 ms · normal"
    })
    expect(row("run:s2:first-heard")?.sublabel).toBe("cut 220 ms · missed 220 ms · degraded")
    expect(row("run:s3:unplayed")).toMatchObject({
      label: "never played",
      sublabel: "stream 3 · leg B · owed 300 ms · failing"
    })
  })

  it("tones a stream's rows and bars by the worse of its bands", () => {
    const tones = new Map((layout.media?.rows ?? []).map((row) => [row.streamId, row.tone]))
    expect([...tones]).toEqual([["run:s0", "normal"], ["run:s2", "degraded"], ["run:s3", "failing"]])
    expect(layout.media?.bars.every((bar) => bar.tone === tones.get(bar.streamId))).toBe(true)
  })

  it("bars the time a stream is sent beside its sender's lane and heard beside its listener's, away from the system's lane", () => {
    const [alice, , bob] = layout.lifelines.map((lifeline) => lifeline.x ?? 0)
    const rowY = (id: string) => layout.media?.rows.find((one) => one.id === id)?.y ?? Number.NaN
    const bars = (layout.media?.bars ?? []).map((bar) => ({
      stream: bar.streamId,
      x: bar.x,
      from: bar.y1 + 6,
      to: bar.y2 - 6
    }))
    expect(bars).toEqual(expect.arrayContaining([
      { stream: "run:s0", x: alice! - 10, from: rowY("run:s0:start"), to: rowY("run:s0:stop") },
      { stream: "run:s0", x: bob! + 4 + 8, from: rowY("run:s0:first-heard"), to: rowY("run:s0:stop") },
      { stream: "run:s2", x: bob! + 4, from: rowY("run:s2:start"), to: rowY("run:s2:stop") },
      { stream: "run:s2", x: alice! - 10 - 8, from: rowY("run:s2:first-heard"), to: rowY("run:s2:stop") }
    ]))
    expect(bars).toHaveLength(4)
  })

  it("places a stream's rows by its start step's recorded row", () => {
    const later = runRecording()
    later["A"] = later["A"]!.replace('"at_us":21000', '"at_us":31000')
    const moved = layoutOf(streams(), later)
    expect(moved.media?.rows.filter((row) => row.streamId === "run:s0").map((row) => row.atMs)).toEqual([52, 54, 633])
    expect(moved.media?.rows.filter((row) => row.streamId === "run:s2").map((row) => row.atMs)).toEqual([44, 267, 622])
  })

  it("draws a stream whose start step has no recorded row nowhere, and says so", () => {
    const pivot = runPivotMedia()
    const lacking = { streams: pivot.streams.map((one, index) => (index === 0 ? { ...one, start: { step: "s99", after_us: 0 } } : one)) }
    const drawn = layoutOf(streams(runReport(), lacking))
    expect(drawn.media?.rows.some((row) => row.streamId === "run:s0")).toBe(false)
    expect(drawn.media?.bars.some((bar) => bar.streamId === "run:s0")).toBe(false)
    expect(drawn.warnings).toEqual(["stream 0: no recorded row of its start step s99, not drawn"])
  })

  it("draws no row the report states no instant for, and no hearing of a stream none heard", () => {
    const { first_heard_ms: _first, last_sent_ms: _last, ...bare } = ALICE_TALKS
    const unheard = runStream({ stream: 2, from_leg: "B", to_leg: undefined, heard: 0, unheard: true, first_heard_ms: undefined })
    const drawn = layoutOf(streams(runReport([bare, unheard])))
    expect(drawn.media?.rows.map((row) => row.id)).toEqual(["run:s0:start", "run:s2:start", "run:s2:stop"])
    expect(drawn.media?.rows.find((row) => row.id === "run:s2:start")?.sublabel).toBe("stream 2 · leg B → heard by none · 30 pkt sent")
    expect(drawn.media?.rows.find((row) => row.id === "run:s2:stop")?.sublabel).toBe(
      "30 pkt sent · 0 of 30 heard · unheard · lost 40 ms · normal"
    )
    expect(drawn.media?.bars.map((bar) => bar.streamId)).toEqual(["run:s0", "run:s2"])
    expect(drawn.warnings).toEqual([])
  })

  it("ends a stream's hearing at its last heard where the report states it", () => {
    const drawn = layoutOf(streams(runReport([{ ...ALICE_TALKS, last_heard_ms: 590 }, BOB_TALKS, BOB_NEVER])))
    const last = drawn.media?.rows.find((row) => row.id === "run:s0:last-heard")
    expect(last).toMatchObject({ label: "last heard", atMs: 631, sublabel: "28 of 30 heard · lost 40 ms · normal" })
    const [, , bob] = drawn.lifelines.map((lifeline) => lifeline.x)
    expect([last?.x1, last?.x2]).toEqual([drawn.lifelines[1]?.x, bob])
    const heard = drawn.media?.bars.find((bar) => bar.streamId === "run:s0" && bar.x > (bob ?? 0))
    expect(heard?.y2).toBe((last?.y ?? 0) + 6)
  })

  it("draws nothing of the system's reference streams", () => {
    expect(layout.media?.rows.some((row) => row.streamId === "run:s1")).toBe(false)
  })

  it("gives the bars of streams one after the other on a lane one column", () => {
    const second = { ...ALICE_TALKS, stream: 3, played: true, first_sent_ms: 0, first_heard_ms: undefined, last_sent_ms: 10 }
    const pivot = runPivotMedia()
    const after = { streams: pivot.streams.map((one, index) => (index === 3 ? { ...one, leg: "A" } : one)) }
    const drawn = layoutOf(streams(runReport([ALICE_TALKS, second]), after))
    const [alice] = drawn.lifelines.map((lifeline) => lifeline.x)
    expect(drawn.media?.bars.filter((bar) => bar.x < (alice ?? 0)).map((bar) => [bar.streamId, bar.x])).toEqual([
      ["run:s0", alice! - 10],
      ["run:s3", alice! - 10]
    ])
  })

  it("renders the rows and the bars toned by band under the arrows", () => {
    const markup = renderToStaticMarkup(<Ladder layout={layout} />)
    expect(markup).toContain("fv-media-row fv-media-start fv-media fv-media-set-run fv-media-normal")
    expect(markup).toContain("fv-media-bar fv-media fv-media-set-run fv-media-degraded")
    expect(markup).toContain("28 of 30 heard · lost 40 ms · normal")
    expect(markup).toContain(">623.0ms<")
    expect(markup.indexOf("fv-media-plane")).toBeLessThan(markup.indexOf("fv-arrow fv-arrow-toSut"))
  })
})

describe("a stream's hearing", () => {
  const listenerBars = (drawn: LadderLayout, streamId: string) => {
    const [, , bob] = drawn.lifelines.map((lifeline) => lifeline.x ?? 0)
    return (drawn.media?.bars ?? []).filter((bar) => bar.streamId === streamId && bar.x > (bob ?? 0))
  }

  it("is barred to no instant the report does not state: a stream that lost its end", () => {
    const partial = { ...ALICE_TALKS, heard: 5, lost_ms: 500, lost: "failing" }
    const drawn = layoutOf(streams(runReport([partial])))
    expect(drawn.media?.rows.map((row) => row.id)).toEqual(["run:s0:start", "run:s0:first-heard", "run:s0:stop"])
    expect(listenerBars(drawn, "run:s0")).toEqual([])
  })

  /** Bob hangs up at 700 ms (s8 his BYE, s7 Alice's taking it at 706 ms) while Alice sends to 705 ms. */
  const bobHangsUp = (): Record<string, string> => {
    const recording = runRecording()
    return {
      A: recording["A"]!.replace('"out","at_us":700000,"step":"s7"', '"in","at_us":706000,"step":"s7"'),
      B: recording["B"]!.replace('"in","at_us":701000,"step":"s8"', '"out","at_us":700000,"step":"s8"')
    }
  }

  it("is barred to no instant the report does not state: a listener that hung up first", () => {
    const alice = { ...ALICE_TALKS, last_sent_ms: 664, sent: 33, counted: 32, heard: 30 }
    const drawn = layoutOf(streams(runReport([alice])), bobHangsUp())
    expect(listenerBars(drawn, "run:s0")).toEqual([])
  })

  it("is barred from its first heard to its last heard, before the listener's BYE, where the report states both", () => {
    const alice = { ...ALICE_TALKS, last_sent_ms: 664, last_heard_ms: 650, sent: 33, counted: 32, heard: 30 }
    const drawn = layoutOf(streams(runReport([alice])), bobHangsUp())
    const rowY = (id: string) => drawn.media?.rows.find((row) => row.id === id)?.y ?? Number.NaN
    expect(listenerBars(drawn, "run:s0").map((bar) => [bar.y1 + 6, bar.y2 - 6])).toEqual([
      [rowY("run:s0:first-heard"), rowY("run:s0:last-heard")]
    ])
    expect(rowY("run:s0:last-heard")).toBeLessThan(messageAt(drawn, "s8").y)
  })
})

describe("a run's ladder given no streams", () => {
  it("has no media and lays out as with none given", () => {
    const plain = buildRecordingLayout(parseRecording(runRecording()), { document: runDocument(), title: "run" })
    expect("media" in plain).toBe(false)
    const empty = layoutOf([])
    expect(empty.media?.rows).toEqual([])
    expect(empty.events).toEqual(plain.events)
    expect(empty.height).toBe(plain.height)
  })
})
