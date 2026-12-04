/**
 * A campaign cell's call details and a run's page over a bundle's media
 * report: the streams stand on the ladder and the report's tables follow it
 * where the bundle holds one; a bundle with none draws the ladder it always
 * drew, and a report that does not read says why and draws nothing.
 */
import { buildRecordingLayout, parseRecording } from "@sip/viewer-core"
import { renderToStaticMarkup } from "react-dom/server"
import { afterEach, describe, expect, it, vi } from "vitest"
import { cellLadder } from "../src/cell-ladder.ts"
import { LadderPane } from "../src/components/LadderPane.tsx"
import { ReplayMedia } from "../src/components/ReplayMedia.tsx"
import { loadSide } from "../src/side.ts"

const line = (seq: number, dir: "in" | "out", atUs: number, step: string, msg: Record<string, unknown>): string =>
  JSON.stringify({ seq, dir, at_us: atUs, step, msg })

/** Alice's leg A sends an INVITE and gets its 200 at 30 ms (s2); Bob's leg B gets the INVITE and answers it. */
const RECORDING = {
  A: [line(1, "out", 0, "s1", { method: "INVITE" }), line(2, "in", 30_000, "s2", { status: 200, reason: "OK", "cseq-method": "INVITE" })].join("\n"),
  B: [line(1, "in", 1_000, "s3", { method: "INVITE" }), line(2, "out", 29_000, "s4", { status: 200, reason: "OK", "cseq-method": "INVITE" })].join("\n")
}

/** The bundle's document: no v3 pivot, its media alone; Alice's stream due 20 ms after her 200. */
const PIVOT = { media: { streams: [{ leg: "A", sender: "peer", start: { step: "s2", after_us: 20_000 } }] } }

const REPORT = {
  mode: "shape",
  audio: "synthetic",
  thresholds: { normal_up_to_ms: 200, failing_past_ms: 500 },
  figures: {
    legs: [],
    streams: [{
      stream: 0,
      from_leg: "A",
      to_leg: "B",
      played: true,
      sent: 30,
      counted: 30,
      heard: 30,
      waited_ms: 0,
      cut_ms: 0,
      cut: "normal",
      lost_ms: 0,
      lost: "normal",
      first_sent_ms: 1,
      first_heard_ms: 2,
      last_sent_ms: 582
    }]
  },
  findings: [],
  hops: []
}

const detail = (media: Record<string, unknown>) => ({ recording: RECORDING, pivot: PIVOT, ...media })

const plain = () =>
  buildRecordingLayout(parseRecording(RECORDING), { title: "cell-1", subtitle: "2 legs · 4 messages" })

describe("a campaign cell's ladder", () => {
  it("stands the streams of its bundle's report among the messages, counting them in its head", () => {
    const { layout, media } = cellLadder(detail({ media: REPORT }), "cell-1")
    expect(layout.subtitle).toBe("2 legs · 4 messages · 1 stream")
    expect(cellLadder(detail({ media: { ...REPORT, figures: { legs: [], streams: [] } } }), "cell-1").layout.subtitle)
      .toBe("2 legs · 4 messages · 0 streams")
    expect(layout.media?.rows.map((row) => [row.id, row.atMs])).toEqual([
      ["run:s0:start", 51],
      ["run:s0:first-heard", 52],
      ["run:s0:stop", 632]
    ])
    expect(media?.media?.streams.map((one) => one.heard)).toEqual([30])
    expect(media?.warnings).toEqual([])
  })

  it("draws the ladder it always drew for a bundle with no report, and reads no media", () => {
    const { layout, media } = cellLadder(detail({}), "cell-1")
    expect(media).toBeUndefined()
    expect(layout).toEqual(plain())
    expect("media" in layout).toBe(false)
  })

  it("draws no stream of a report that does not read, and says why", () => {
    const { layout, media } = cellLadder(detail({ mediaProblem: "media.json: Unexpected token" }), "cell-1")
    expect(media?.media).toBeUndefined()
    expect(media?.warnings).toEqual(["media.json: Unexpected token"])
    expect(layout).toEqual(plain())
  })

  it("draws no stream of a report that lacks its figures, and says why", () => {
    const { layout, media } = cellLadder(detail({ media: { mode: "shape" } }), "cell-1")
    expect(media?.warnings).toEqual(["media.json: no figures"])
    expect(layout).toEqual(plain())
  })
})

describe("the report's tables in the call details", () => {
  const read = cellLadder(detail({ media: REPORT }), "cell-1").media!
  const markup = renderToStaticMarkup(<ReplayMedia read={read} />)

  it("show the report's head and its streams' figures", () => {
    expect(markup).toContain("<span>streams judged 1</span>")
    expect(markup).toContain("sent 30 · counted 30 · heard 30")
    expect(markup).toContain("normal ≤ 200 ms · degraded ≤ 500 ms · failing &gt; 500 ms")
  })

  it("leave the run, the lane, the bundle and the lines to the details around them", () => {
    expect(markup).not.toContain("<h4>")
    expect(markup).not.toContain("bundle")
    expect(markup).not.toContain("media-lines")
  })
})

describe("the ladder's pane", () => {
  const pane = (media: Record<string, unknown>) =>
    renderToStaticMarkup(
      <LadderPane layout={cellLadder(detail(media), "cell-1").layout} selectedId={undefined} onSelect={() => undefined} />
    )

  it("reads the streams' bars in one line under a ladder that draws them", () => {
    const markup = pane({ media: REPORT })
    expect(markup).toContain("fv-media-legend")
    expect(markup.indexOf("fv-media-legend")).toBeGreaterThan(markup.indexOf("ladder-scroll"))
    expect(markup).toContain("> sent<")
    expect(markup).toContain("> heard<")
  })

  it("has no such line under a ladder with no stream", () => {
    expect(pane({})).not.toContain("fv-media-legend")
  })
})

describe("a run's page", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  const serving = (media: Record<string, unknown>): void => {
    const run = {
      id: "replays~cell-1",
      rootId: "replays",
      runId: "cell-1",
      caseKey: "cell-1",
      path: "/nowhere/cell-1",
      bundle: "/nowhere/cell-1",
      legs: ["A", "B"],
      verdict: null,
      timing: null,
      runConfig: null,
      ...detail(media)
    }
    vi.stubGlobal("fetch", () => Promise.resolve(new Response(JSON.stringify(run), { status: 200 })))
  }

  it("stands its bundle's streams on its ladder, a compare's side none", async () => {
    serving({ media: REPORT })
    const page = await loadSide({ kind: "run", id: "replays~cell-1" }, { media: true })
    expect(page.layout?.media?.rows).toHaveLength(3)
    const compared = await loadSide({ kind: "run", id: "replays~cell-1" })
    expect(compared.layout).not.toHaveProperty("media")
  })

  it("draws the ladder it always drew for a bundle with no report", async () => {
    serving({})
    const page = await loadSide({ kind: "run", id: "replays~cell-1" }, { media: true })
    expect(page.layout).toEqual(buildRecordingLayout(parseRecording(RECORDING), { title: "cell-1", subtitle: "2 legs · 4 messages" }))
  })
})
