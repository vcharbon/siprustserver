import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it } from "vitest"
import { FlowsLadder } from "../src/components/FlowsLadder.tsx"
import { buildFlowsLayout } from "../src/flows/layout.ts"
import { captureMediaSet, type FlowsMediaRow } from "../src/flows/media-layout.ts"
import { streamEnds } from "../src/flows/media.ts"
import { parseFlowsDocument } from "../src/flows/parse.ts"
import { AFTER, CALLEE, CALLER, mediaDocument } from "./media-fixture.ts"

const read = (value: unknown = mediaDocument()) => {
  const parsed = parseFlowsDocument(value)
  if (!parsed.ok) throw new Error(parsed.reason)
  return parsed.document
}

const rowsOf = (rows: readonly FlowsMediaRow[], ssrc: number, document = read()) => {
  const stream = document.groups[0]?.media?.streams.find((entry) => entry.ssrc === ssrc)
  return rows.filter((row) => row.streamId === `capture:g0:s${stream?.index}`)
}

describe("a group's media, read", () => {
  it("reads every stream it can draw and the call's screening", () => {
    const media = read().groups[0]?.media
    expect(media?.streams.map((stream) => stream.ssrc)).toEqual([0x2000, 0x3000, 0x4000, 0x5000, 0x6000])
    expect(media).toMatchObject({ signalled: "read", fit: 2, fitWithNotes: 1, unfit: 1, rtcpWithoutStream: 1 })
    expect(media?.elsewhere).toEqual([{ kind: "media-rtcp/sender-silent", count: 1 }])
    expect(media?.streams[1]).toMatchObject({ lost: 4, reordered: 1, ssrcChange: 0x1111, afterAnswerUs: 50_000 })
    expect(media?.streams[1]?.screening.findings).toEqual([
      { kind: "media-address/unstated", count: 3 },
      { kind: "media-timestamp/step", count: 1 }
    ])
  })

  it("reads a group with no media section as none, and one with no stream as an empty list", () => {
    const document = read()
    expect(document.groups[1]?.media).toBeUndefined()
    const bare = mediaDocument()
    bare.groups[0]!.media = { screening: { signalled: "none", fit: 0, fit_with_notes: 0, unfit: 0 } } as never
    expect(read(bare).groups[0]?.media?.streams).toEqual([])
  })

  it("leaves out a stream that lacks an address, with a warning", () => {
    const { src: _src, ...nameless } = AFTER
    const document = read(mediaDocument([nameless]))
    expect(document.groups[0]?.media?.streams).toEqual([])
    expect(document.warnings).toContain("group 0 stream 0: no src")
  })

  it("keeps no digit: an RFC 4733 event is its instant and its packets", () => {
    const event = read().groups[0]?.media?.streams[0]?.telephoneEvents[0]
    expect(event).toEqual({ timestamp: 16_000, atUs: 2_000_000, packets: 10 })
  })
})

describe("who sends to whom", () => {
  it("flows toward the description's author unless it states the source alone", () => {
    expect(streamEnds({ author: "caller", announcedBy: "both" })).toEqual({ sender: "callee", receiver: "caller" })
    expect(streamEnds({ author: "callee", announcedBy: "destination" })).toEqual({ sender: "caller", receiver: "callee" })
    expect(streamEnds({ author: "caller", announcedBy: "source" })).toEqual({ sender: "caller", receiver: "callee" })
    expect(streamEnds({ author: undefined, announcedBy: "both" })).toBeUndefined()
  })
})

describe("the streams on the source ladder", () => {
  const document = read()
  const layout = buildFlowsLayout(document)
  const x = (socket: string) => layout.lifelines.find((lifeline) => lifeline.id === socket)?.x
  const answer = layout.rows.find((row) => row.message.status === 200 && row.message.cseqMethod === "INVITE")!
  const bye = layout.rows.find((row) => row.message.method === "BYE")!

  it("stands a stream on the lanes of its hop's dialog ends, sender to taker", () => {
    const [early] = rowsOf(layout.media.rows, 0x2000)
    const [after] = rowsOf(layout.media.rows, 0x3000)
    const [fromCaller] = rowsOf(layout.media.rows, 0x4000)
    expect([early?.x1, early?.x2]).toEqual([x(CALLEE), x(CALLER)])
    expect([after?.x1, after?.x2]).toEqual([x(CALLER), x(CALLEE)])
    expect([fromCaller?.x1, fromCaller?.x2]).toEqual([x(CALLER), x(CALLEE)])
  })

  it("puts a stream's start before or after the answer on the ladder's own time", () => {
    const [early] = rowsOf(layout.media.rows, 0x2000)
    const [after] = rowsOf(layout.media.rows, 0x3000)
    expect(early!.y).toBeLessThan(answer.y)
    expect(after!.y).toBeGreaterThan(answer.y)
    expect(early?.atMs).toBe(60)
    expect(after?.atMs).toBe(150)
    const stops = layout.media.rows.filter((row) => row.kind === "stop")
    expect(stops.every((row) => row.y < bye.y)).toBe(true)
  })

  it("draws each event of a stream as a row of its own, in capture time", () => {
    const early = rowsOf(layout.media.rows, 0x2000)
    expect(early.map((row) => row.kind)).toEqual(["start", "payload-type", "event", "gap", "stop"])
    expect(early.map((row) => row.label)).toEqual(["RTP start · PT 0", "PT 101", "RFC 4733 event", "gap 400 ms", "RTP stop"])
    expect(early[2]?.sublabel).toBe("10 pkt · RTP ts 16000")
    expect(early[4]?.sublabel).toBe("100 pkt · 3.84 s")
    const [after] = rowsOf(layout.media.rows, 0x3000)
    expect(after?.sublabel).toBe("leg 0 · SSRC 0x00003000 · after 0x00001111 · 100 pkt · unfit")
  })

  it("gives no message row and no media row the same height", () => {
    const heights = [...layout.rows.map((row) => row.y), ...layout.media.rows.map((row) => row.y)]
    expect(new Set(heights).size).toBe(heights.length)
    expect(layout.height).toBeGreaterThan(Math.max(...heights))
  })

  it("draws a stream whose hop shows no initial INVITE in a column of its own", () => {
    const [orphan] = rowsOf(layout.media.rows, 0x5000)
    expect(layout.media.unplacedX).toBeGreaterThan(Math.max(x(CALLER)!, x(CALLEE)!))
    expect([orphan?.x1, orphan?.x2]).toEqual([layout.media.unplacedX, layout.media.unplacedX])
    expect(layout.media.placements.find((placement) => placement.stream.ssrc === 0x5000)?.place.kind).toBe("unplaced")
  })

  it("draws no row for a stream with no packet, and still lists it", () => {
    expect(rowsOf(layout.media.rows, 0x6000)).toEqual([])
    expect(layout.media.placements.find((placement) => placement.stream.ssrc === 0x6000)?.place.kind).toBe("lane")
    expect(layout.media.bars.map((bar) => bar.fitness)).toEqual(["fit_with_notes", "unfit", "fit", "fit"])
  })

  it("draws no stream of a leg the reader put away", () => {
    const narrowed = buildFlowsLayout(document, { legs: [1] })
    expect(narrowed.media.rows).toEqual([])
    expect(new Set(narrowed.media.placements.map((placement) => placement.place.kind))).toEqual(new Set(["hidden"]))
    expect(narrowed.subtitle).not.toContain("media streams")
    expect(layout.subtitle).toContain("4 media streams")
  })

  it("lays a second set beside the capture's, on its own instant zero", () => {
    const capture = captureMediaSet(document)
    const replay = {
      key: "replay",
      streams: capture.streams.filter((entry) => entry.stream.ssrc === 0x2000).map((entry) => ({
        ...entry,
        t0Us: entry.t0Us + 20_000
      }))
    }
    const both = buildFlowsLayout(document, { media: [capture, replay] })
    const bars = both.media.bars.filter((bar) => bar.streamId.endsWith(":g0:s0"))
    expect(bars.map((bar) => bar.setKey)).toEqual(["capture", "replay"])
    expect(bars[1]!.x).toBeGreaterThan(bars[0]!.x)
    const replayStart = both.media.rows.find((row) => row.setKey === "replay" && row.kind === "start")
    expect(replayStart?.atMs).toBe(80)
    expect(replayStart?.sublabel.startsWith("replay · ")).toBe(true)
  })

  it("draws no media where the document has none", () => {
    const quiet = buildFlowsLayout(read({ ...mediaDocument(), groups: [{ legs: [0], t0_us: 1_000_000 }] }))
    expect(quiet.media.rows).toEqual([])
    expect(quiet.media.bars).toEqual([])
    expect(quiet.rows.map((row) => row.y)).toEqual(quiet.rows.map((_, row) => quiet.rows[0]!.y + row * 38))
  })
})

describe("the media plane rendered", () => {
  const markup = renderToStaticMarkup(<FlowsLadder layout={buildFlowsLayout(read())} selectedStream="capture:g0:s1" />)

  it("colours each bar by its fitness through a class, the selected one marked", () => {
    expect(markup).toContain("fv-media-bar fv-media fv-media-set-capture fv-media-notes")
    expect(markup).toContain("fv-media-bar fv-media fv-media-set-capture fv-media-unfit fv-media-selected")
    expect(markup).toContain("fv-media-bar fv-media fv-media-set-capture fv-media-fit")
    expect(markup).toContain("no lane")
  })

  it("names no colour of its own", () => {
    expect(markup).not.toMatch(/#[0-9a-fA-F]{3,8}\b|rgba?\(|hsl\(/)
  })
})
