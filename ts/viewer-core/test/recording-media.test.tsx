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
  })

  it("copies as text each stream's row where the ladder draws it, every message line as without streams", () => {
    const plain = buildRecordingLayout(parseRecording(runRecording()), { document: runDocument(), title: "run" })
    const lines = ladderToText(layout).split("\n")
    expect(lines.filter((line) => !line.startsWith("  run:")).join("\n")).toBe(ladderToText(plain))
    expect(lines.filter((line) => line.startsWith("  run:")).map((line) => line.trim().split(" ")[0])).toEqual(
      slots(layout).filter((slot) => slot.startsWith("run:"))
    )
    expect(lines).toContain("  run:s0:stop +0.623000 uac1 -> SUT | RTP stop | 30 sent · 28 heard · lost 40 ms")
    expect(lines.indexOf("  run:s3:unplayed +0.701500 uas1 -> SUT | never played · stream 3 | leg B · owed 300 ms · failing"))
      .toBe(lines.findIndex((line) => line.startsWith("  m9 ")) - 1)
  })

  it("times each stream's row from the first message, as the message lines are, on a recording that starts late", () => {
    const late = Object.fromEntries(
      Object.entries(runRecording()).map(([leg, text]) => [
        leg,
        text.replace(/"at_us":(\d+)/g, (_, us: string) => `"at_us":${Number(us) + 3_000_000}`)
      ])
    )
    const shifted = layoutOf(streams(), late)
    expect(shifted.media?.rows.find((row) => row.id === "run:s0:start")?.atMs).toBe(3042)
    expect(ladderToText(shifted)).toBe(ladderToText(layout))
  })

  it("labels each row with the stream's figures, a band's word only where it is not normal, the figures in full its tooltip", () => {
    const row = (id: string) => layout.media?.rows.find((one) => one.id === id)
    expect(row("run:s0:start")).toMatchObject({ label: "RTP start · stream 0", sublabel: "leg A → B" })
    expect(row("run:s0:first-heard")).toMatchObject({ label: "first heard", sublabel: "cut 0 ms" })
    expect(row("run:s0:stop")).toMatchObject({ label: "RTP stop", sublabel: "30 sent · 28 heard · lost 40 ms" })
    expect(row("run:s2:first-heard")).toMatchObject({ label: "first heard · degraded", sublabel: "cut 220 ms" })
    expect(row("run:s3:unplayed")).toMatchObject({
      label: "never played · stream 3",
      sublabel: "leg B · owed 300 ms · failing"
    })
    expect(row("run:s0:stop")?.title).toBe(
      "stream 0, leg A to leg B; due at s4; 30 sent, 30 counted, 28 heard, 0 withheld; " +
        "waited 0 ms, cut 0 ms, missed at start 0 ms (normal); lost 40 ms (normal)"
    )
    expect(row("run:s3:unplayed")?.title).toContain("never played")
  })

  it("tones a stream's rows and bars by the worse of its bands", () => {
    const tones = new Map((layout.media?.rows ?? []).map((row) => [row.streamId, row.tone]))
    expect([...tones]).toEqual([["run:s0", "normal"], ["run:s2", "degraded"], ["run:s3", "failing"]])
    expect(layout.media?.bars.every((bar) => bar.tone === tones.get(bar.streamId))).toBe(true)
  })

  it("bars the time a stream is sent beside its sender's lane and heard, hollow, beside its listener's, away from the system's lane", () => {
    const heard = layoutOf(streams(runReport([
      { ...ALICE_TALKS, last_heard_ms: 584 },
      { ...BOB_TALKS, last_heard_ms: 583 },
      BOB_NEVER
    ])))
    const [alice, , bob] = heard.lifelines.map((lifeline) => lifeline.x ?? 0)
    const rowY = (id: string) => heard.media?.rows.find((one) => one.id === id)?.y ?? Number.NaN
    const bars = (heard.media?.bars ?? []).map((bar) => ({
      stream: bar.streamId,
      x: bar.x,
      from: bar.y1 + 6,
      to: bar.y2 - 6,
      heard: bar.heard
    }))
    expect(bars).toEqual(expect.arrayContaining([
      { stream: "run:s0", x: alice! - 10, from: rowY("run:s0:start"), to: rowY("run:s0:stop"), heard: false },
      { stream: "run:s0", x: bob! + 4 + 8, from: rowY("run:s0:first-heard"), to: rowY("run:s0:last-heard"), heard: true },
      { stream: "run:s2", x: bob! + 4, from: rowY("run:s2:start"), to: rowY("run:s2:stop"), heard: false },
      { stream: "run:s2", x: alice! - 10 - 8, from: rowY("run:s2:first-heard"), to: rowY("run:s2:last-heard"), heard: true }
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
    expect(drawn.media?.rows.find((row) => row.id === "run:s2:start")?.sublabel).toBe("leg B")
    expect(drawn.media?.rows.find((row) => row.id === "run:s2:stop")).toMatchObject({
      label: "RTP stop · unheard",
      sublabel: "30 sent · heard by none"
    })
    expect(drawn.media?.bars.map((bar) => bar.streamId)).toEqual(["run:s0", "run:s2"])
    expect(drawn.warnings).toEqual(["stream 3: the report states no outcome of it, not drawn"])
  })

  it("ends a stream's hearing at its last heard where the report states it", () => {
    const drawn = layoutOf(streams(runReport([{ ...ALICE_TALKS, last_heard_ms: 590 }, BOB_TALKS, BOB_NEVER])))
    const last = drawn.media?.rows.find((row) => row.id === "run:s0:last-heard")
    expect(last).toMatchObject({ label: "last heard", atMs: 631, sublabel: "28 heard · lost 40 ms" })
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

  it("renders the rows with their tooltips and the bars toned by band, the heard ones hollow, under the arrows", () => {
    const heard = layoutOf(streams(runReport([{ ...ALICE_TALKS, last_heard_ms: 584 }, BOB_TALKS, BOB_NEVER])))
    const markup = renderToStaticMarkup(<Ladder layout={heard} />)
    expect(markup).toContain("fv-media-row fv-media-start fv-media fv-media-set-run fv-media-normal")
    expect(markup).toContain("fv-media-bar fv-media fv-media-set-run fv-media-degraded")
    expect(markup).toContain("fv-media-bar fv-media-heard fv-media fv-media-set-run fv-media-normal")
    expect(markup).toContain("30 sent · 28 heard · lost 40 ms")
    expect(markup).toContain("<title>stream 0, leg A to leg B; due at s4;")
    expect(markup).toContain(">623.0ms<")
    expect(markup.indexOf("fv-media-plane")).toBeLessThan(markup.indexOf("fv-arrow fv-arrow-toSut"))
  })
})

describe("a stream's telephone events, longest gap and payload types", () => {
  const ALICE_KEYS = {
    ...ALICE_TALKS,
    last_heard_ms: 584,
    longest_lost_ms: 20,
    payload_types: [0, 101],
    events: [
      { after_due_ms: 201, packets: 8, heard_packets: 5, digit: 1 },
      { after_due_ms: 401, packets: 3, heard_packets: 3 }
    ]
  }
  const drawn = layoutOf(streams(runReport([ALICE_KEYS, BOB_TALKS, BOB_NEVER])))
  const row = (id: string) => drawn.media?.rows.find((one) => one.id === id)

  it("draws each event a row of its own from the sender to the system at its first packet, its symbol and counts", () => {
    const [alice, sut] = drawn.lifelines.map((lifeline) => lifeline.x)
    expect(row("run:s0:event:0")).toMatchObject({ atMs: 242, x1: alice, x2: sut, label: "DTMF 1", sublabel: "8 sent · 5 heard" })
    expect(row("run:s0:event:1")).toMatchObject({ atMs: 442, label: "RFC 4733 event", sublabel: "3 sent · 3 heard" })
    expect(slots(drawn).filter((slot) => slot.startsWith("run:s0"))).toEqual([
      "run:s0:start",
      "run:s0:first-heard",
      "run:s0:event:0",
      "run:s0:event:1",
      "run:s0:stop",
      "run:s0:last-heard"
    ])
  })

  it("marks each event on the sender's bar at its row, its digit and counts its tooltip", () => {
    const sent = drawn.media?.bars.find((bar) => bar.streamId === "run:s0" && bar.heard === false)
    expect(drawn.media?.marks).toEqual([
      { streamId: "run:s0", setKey: "run", x: sent!.x + 3, y: row("run:s0:event:0")?.y, tone: "normal", title: "DTMF 1 at 201 ms: 8 sent, 5 heard" },
      { streamId: "run:s0", setKey: "run", x: sent!.x + 3, y: row("run:s0:event:1")?.y, tone: "normal", title: "RFC 4733 event at 401 ms: 3 sent, 3 heard" }
    ])
    const markup = renderToStaticMarkup(<Ladder layout={drawn} />)
    expect(markup).toContain('class="fv-media-mark fv-media fv-media-set-run fv-media-normal"')
    expect(markup).toContain("<title>DTMF 1 at 201 ms: 8 sent, 5 heard</title>")
  })

  it("names the payload types on the start row and the longest gap beside the loss on the last row, both in the tooltip", () => {
    expect(row("run:s0:start")?.sublabel).toBe("leg A → B · PT 0/101")
    expect(row("run:s0:last-heard")?.sublabel).toBe("28 heard · lost 40 ms · longest 20 ms")
    expect(row("run:s0:stop")?.sublabel).toBe("30 sent · 28 heard · lost 40 ms")
    expect(row("run:s0:stop")?.title).toBe(
      "stream 0, leg A to leg B; due at s4; 30 sent, 30 counted, 28 heard, 0 withheld; " +
        "waited 0 ms, cut 0 ms, missed at start 0 ms (normal); lost 40 ms (normal), the longest gap 20 ms; " +
        "payload types 0, 101; DTMF 1 at 201 ms: 8 sent, 5 heard; RFC 4733 event at 401 ms: 3 sent, 3 heard"
    )
    expect(row("run:s0:event:0")?.title).toMatch(/^DTMF 1 at 201 ms: 8 sent, 5 heard; stream 0, leg A/)
  })

  it("puts the longest gap on the stop row where the stream has no last-heard row", () => {
    const { last_heard_ms: _last, ...unended } = ALICE_KEYS
    const stopped = layoutOf(streams(runReport([unended, BOB_TALKS, BOB_NEVER])))
    expect(stopped.media?.rows.find((one) => one.id === "run:s0:stop")?.sublabel).toBe(
      "30 sent · 28 heard · lost 40 ms · longest 20 ms"
    )
  })

  it("copies as text each event's row and figures as the ladder draws them", () => {
    const lines = ladderToText(drawn).split("\n")
    expect(lines).toContain("  run:s0:event:0 +0.242000 uac1 -> SUT | DTMF 1 | 8 sent · 5 heard")
    expect(lines).toContain("  run:s0:start +0.042000 uac1 -> SUT | RTP start · stream 0 | leg A → B · PT 0/101")
    expect(lines).toContain("  run:s0:last-heard +0.625000 SUT -> uas1 | last heard | 28 heard · lost 40 ms · longest 20 ms")
  })

  it("draws a report without those keys as before: no event row, no mark, no legend entry", () => {
    const plain = layoutOf()
    expect(plain.media).not.toHaveProperty("marks")
    expect(plain.media?.rows.some((one) => one.kind === "event")).toBe(false)
    expect(renderToStaticMarkup(<Ladder layout={plain} />)).not.toContain("fv-media-mark")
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

describe("a report whose instants contradict each other", () => {
  it("draws no bar from an instant to an earlier one, and says so", () => {
    const backwards = { ...BOB_TALKS, last_heard_ms: 100, last_sent_ms: 1 }
    const drawn = layoutOf(streams(runReport([ALICE_TALKS, backwards, BOB_NEVER])))
    expect(drawn.media?.bars.some((bar) => bar.streamId === "run:s2")).toBe(false)
    expect(drawn.media?.bars.every((bar) => bar.y2 > bar.y1)).toBe(true)
    expect(drawn.warnings).toEqual([
      "stream 2: its stop precedes its start, that bar not drawn",
      "stream 2: its last-heard precedes its first-heard, that bar not drawn"
    ])
  })
})

describe("a stream that sent nothing", () => {
  const row = (drawn: LadderLayout, id: string) => drawn.media?.rows.find((one) => one.id === id)

  it("stands at its due instant saying every packet was withheld", () => {
    const withheld = runStream({
      withheld: 30,
      sent: 0,
      counted: 0,
      heard: 0,
      unheard: true,
      cut: "failing",
      lost_ms: 0,
      first_sent_ms: undefined,
      first_heard_ms: undefined,
      last_sent_ms: undefined
    })
    const drawn = layoutOf(streams(runReport([withheld, BOB_TALKS, BOB_NEVER])))
    expect(drawn.media?.rows.filter((one) => one.streamId === "run:s0")).toEqual([
      expect.objectContaining({ id: "run:s0:unplayed", atMs: 41, label: "nothing sent · stream 0", sublabel: "leg A · withheld 30" })
    ])
    expect(drawn.media?.bars.some((bar) => bar.streamId === "run:s0")).toBe(false)
  })

  it("stands at its due instant saying why its plan set it aside, or that its leg ended before it", () => {
    const report = {
      ...runReport([]),
      figures: {
        streams: [],
        legs: [
          { leg: "A", unplayed: [[0, "payload type 8 not negotiated"]], ended_before: [] },
          { leg: "B", unplayed: [], ended_before: [2] }
        ]
      }
    }
    const drawn = layoutOf(streams(report))
    expect(row(drawn, "run:s0:unplayed")).toMatchObject({
      atMs: 41,
      label: "not played · stream 0",
      sublabel: "leg A · payload type 8 not negotiated"
    })
    expect(row(drawn, "run:s2:unplayed")).toMatchObject({
      atMs: 42,
      label: "not played · stream 2",
      sublabel: "leg B · leg ended before it was due"
    })
    expect(drawn.warnings).toEqual(["stream 3: the report states no outcome of it, not drawn"])
  })

  it("cuts a long reason to the lane's width, the reason whole in its tooltip", () => {
    const why = "its offer stated no payload type the endpoint plays, nor any the answer allowed"
    const report = { ...runReport([]), figures: { streams: [], legs: [{ leg: "A", unplayed: [[0, why]], ended_before: [] }] } }
    const drawn = row(layoutOf(streams(report)), "run:s0:unplayed")
    expect(drawn?.sublabel).toHaveLength(52)
    expect(drawn?.sublabel.endsWith("…")).toBe(true)
    expect(drawn?.title).toContain(why)
  })
})

describe("a stream that waited or withheld", () => {
  const row = (drawn: LadderLayout, id: string) => drawn.media?.rows.find((one) => one.id === id)

  it("says its packets withheld on its start and its stop, and its due step where its first packet left a packet time late", () => {
    const early = runStream({ withheld: 24, first_sent_ms: 480, first_heard_ms: 482, last_sent_ms: 1060 })
    const drawn = layoutOf(streams(runReport([early, BOB_TALKS, BOB_NEVER])))
    expect(row(drawn, "run:s0:start")?.sublabel).toBe("leg A → B · due at s4 · withheld 24")
    expect(row(drawn, "run:s0:stop")?.sublabel).toBe("30 sent · 28 heard · lost 40 ms · withheld 24")
  })

  it("says how long it waited for an address, and what its listener missed past the cut", () => {
    const waited = runStream({ waited_ms: 120, first_sent_ms: 120, first_heard_ms: 122 })
    const drawn = layoutOf(streams(runReport([waited, BOB_TALKS, BOB_NEVER])))
    expect(row(drawn, "run:s0:start")?.sublabel).toBe("leg A → B · due at s4 · waited 120 ms")
    expect(row(drawn, "run:s0:first-heard")?.sublabel).toBe("cut 0 ms · missed 120 ms")
  })

  it("says no due step where its first packet left within a packet time", () => {
    const prompt = runStream({ first_sent_ms: 20 })
    expect(row(layoutOf(streams(runReport([prompt, BOB_TALKS, BOB_NEVER]))), "run:s0:start")?.sublabel).toBe("leg A → B")
  })
})

describe("a stream's anchor", () => {
  it("is the first recorded row of its start step, a retransmission of it later moving nothing", () => {
    const at = (seq: number, dir: "in" | "out", atUs: number, step: string, msg: Record<string, unknown>) =>
      JSON.stringify({ seq, dir, at_us: atUs, step, msg })
    const ok = { status: 200, reason: "OK", "cseq-method": "INVITE" }
    const retransmitted = {
      ...runRecording(),
      A: [
        at(1, "out", 0, "s1", { method: "INVITE" }),
        at(2, "in", 21_000, "s4", ok),
        at(3, "out", 21_500, "s5", { method: "ACK" }),
        at(4, "in", 400_000, "s4", ok),
        at(5, "out", 700_000, "s7", { method: "BYE" }),
        at(6, "in", 702_000, "s10", { status: 200, reason: "OK", "cseq-method": "BYE" })
      ].join("\n")
    }
    const drawn = layoutOf(streams(), retransmitted)
    expect(drawn.media?.rows.filter((row) => row.streamId === "run:s0").map((row) => row.atMs)).toEqual([42, 44, 623])
  })
})

describe("two streams of one leg handing over at one instant", () => {
  it("stops the first before the second starts, the second's bar in the first's column", () => {
    const pivot = runPivotMedia()
    const handover = {
      streams: pivot.streams.map((one, index) =>
        index === 3 ? { leg: "A", sender: "peer", start: { step: "s4", after_us: 320_000 } } : one
      )
    }
    const first = runStream({ last_sent_ms: 300 })
    const second = runStream({ stream: 3, first_sent_ms: 0, first_heard_ms: 2, last_sent_ms: 200 })
    const drawn = layoutOf(streams(runReport([first, BOB_TALKS, second]), handover))
    const ids = (drawn.media?.rows ?? []).map((row) => row.id)
    expect(ids.indexOf("run:s0:stop")).toBe(ids.indexOf("run:s3:start") - 1)
    expect(drawn.media?.rows.find((row) => row.id === "run:s0:stop")?.atMs).toBe(341)
    expect(drawn.media?.rows.find((row) => row.id === "run:s3:start")?.atMs).toBe(341)
    const [alice] = drawn.lifelines.map((lifeline) => lifeline.x ?? 0)
    expect(drawn.media?.bars.filter((bar) => bar.x < (alice ?? 0)).map((bar) => [bar.streamId, bar.x])).toEqual(
      expect.arrayContaining([["run:s0", alice! - 10], ["run:s3", alice! - 10]])
    )
  })
})

describe("a stream's labels on a long call", () => {
  /** The small type's widest plausible advance, a little over what a browser draws for these labels. */
  const SMALL_CHAR_PX = 4.2
  const LABEL_CHAR_PX = 7

  it("fit between the lanes they join, the longest plausible figures included", () => {
    const pivot = runPivotMedia()
    const atTen = { streams: pivot.streams.map((one, index) => (index === 0 ? { ...one, start: { step: "s10", after_us: 0 } } : one)) }
    const long = runStream({
      sent: 9000,
      counted: 9000,
      heard: 8990,
      withheld: 250,
      waited_ms: 120,
      cut_ms: 1200,
      cut: "failing",
      lost_ms: 1200,
      lost: "degraded",
      first_sent_ms: 120,
      first_heard_ms: 1322,
      last_heard_ms: 179_970,
      last_sent_ms: 179_980,
      longest_lost_ms: 1200,
      payload_types: [0, 101],
      events: [{ after_due_ms: 150_000, packets: 1200, heard_packets: 1199, digit: 11 }]
    })
    const unheard = runStream({
      stream: 2,
      from_leg: "B",
      to_leg: undefined,
      sent: 9000,
      counted: 9000,
      heard: 0,
      unheard: true,
      withheld: 250,
      cut: "failing",
      first_heard_ms: undefined,
      last_sent_ms: 179_980
    })
    const drawn = layoutOf(streams(runReport([long, unheard, BOB_NEVER]), atTen))
    const rows = drawn.media?.rows ?? []
    expect(rows.length).toBeGreaterThan(5)
    for (const row of rows) {
      const room = Math.abs(row.x2 - row.x1)
      expect(row.sublabel.length * SMALL_CHAR_PX, `${row.id}: ${row.sublabel}`).toBeLessThanOrEqual(room)
      expect(row.label.length * LABEL_CHAR_PX, `${row.id}: ${row.label}`).toBeLessThanOrEqual(room)
    }
  })
})

describe("a message's time beside a lane with stream bars", () => {
  it("stands right of the bars, and where no bar stands where it always stood", () => {
    const heard = layoutOf(streams(runReport([{ ...ALICE_TALKS, last_heard_ms: 584 }, BOB_TALKS, BOB_NEVER])))
    const [, sut, bob] = heard.lifelines.map((lifeline) => lifeline.x ?? 0)
    const barsRight = Math.max(...(heard.media?.bars ?? []).filter((bar) => bar.x > bob!).map((bar) => bar.x + 6))
    const badgeXs = [...renderToStaticMarkup(<Ladder layout={heard} />).matchAll(/<text x="([\d.]+)"[^>]*class="fv-arrow-badges"/g)]
      .map((match) => Number(match[1]))
    expect(badgeXs.filter((x) => x > bob!).every((x) => x > barsRight)).toBe(true)
    expect(badgeXs).toContain(sut! + 12)
    const plain = buildRecordingLayout(parseRecording(runRecording()), { document: runDocument(), title: "run" })
    const plainXs = [...renderToStaticMarkup(<Ladder layout={plain} />).matchAll(/<text x="([\d.]+)"[^>]*class="fv-arrow-badges"/g)]
      .map((match) => Number(match[1]))
    expect(plainXs).toContain(bob! + 12)
  })
})

describe("a leg named as an object's own key", () => {
  it("has no lane, its stream not drawn and said so, nothing drawn at no number", () => {
    const strange = runStream({ from_leg: "constructor", to_leg: "toString" })
    const pivot = runPivotMedia()
    const onStrange = { streams: pivot.streams.map((one, index) => (index === 0 ? { ...one, leg: "constructor" } : one)) }
    const drawn = layoutOf(streams(runReport([strange, BOB_TALKS, BOB_NEVER]), onStrange))
    expect(drawn.media?.rows.some((row) => row.streamId === "run:s0")).toBe(false)
    expect(drawn.warnings).toContain("stream 0: leg constructor has no lane, not drawn")
    expect(renderToStaticMarkup(<Ladder layout={drawn} />)).not.toContain("NaN")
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
