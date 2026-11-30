/**
 * A replay's media on a case's page: each captured stream's row followed by
 * the replay's outcome for the stream cut from it, its figures beside their
 * bands, what differs from the capture; a replay with no capture listing its
 * streams alone; the replay a page opens on; and a page with no replay left
 * as it was.
 */
import { buildFlowsLayout, captureMediaSet, parseFlowsDocument, replayMediaSet } from "@sip/viewer-core"
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it } from "vitest"
import type { CaseReplay } from "../src/api.ts"
import { CallMedia } from "../src/components/CallMedia.tsx"
import { ReplayMedia } from "../src/components/ReplayMedia.tsx"
import { differenceText, pickedReplay, readReplay, replayKey } from "../src/replay-media.ts"

const SIP_A = "192.0.2.10:5060"
const SIP_B = "198.51.100.20:5060"

const party = (tag: string | null) => ({ uri: "sip:5551234@example.invalid", tag })

const msg = (atUs: number, src: string, dst: string, summary: Record<string, unknown>) => ({
  ts_us: 1_000_000 + atUs,
  src,
  dst,
  hop: 0,
  retx: false,
  raw: "",
  summary: { from: party("a1"), to: party(null), ...summary }
})

const captured = (ssrc: number, fields: Record<string, unknown> = {}) => ({
  leg: 0,
  hop: 0,
  author: "caller",
  announced_by: "both",
  src: "198.51.100.20:50000",
  dst: "192.0.2.10:40000",
  ssrc,
  packets: 50,
  first_us: 120_000,
  last_us: 1_120_000,
  payload_types: [{ pt: 0, packets: 50, first_us: 120_000, last_us: 1_120_000 }],
  sequence: { lost: 2, reordered: 0 },
  screening: { fitness: "fit", pass_through: "applied" },
  ...fields
})

const flows = (() => {
  const read = parseFlowsDocument({
    schema: 5,
    legs: [{
      call_id: "c-1@example.invalid",
      msgs: [
        msg(0, SIP_A, SIP_B, { kind: "request", method: "INVITE", uri: "sip:5551234@example.invalid", cseq: { seq: 1, method: "INVITE" } }),
        msg(100_000, SIP_B, SIP_A, { kind: "response", status: 200, reason: "OK", cseq: { seq: 1, method: "INVITE" } })
      ]
    }],
    groups: [{
      legs: [0],
      t0_us: 1_000_000,
      media: {
        streams: [
          captured(0x10),
          captured(0x20, { announced_by: "source", src: "192.0.2.10:40000", dst: "198.51.100.20:50000" }),
          captured(0x30),
          captured(0x40)
        ],
        screening: { signalled: "read", fit: 4, fit_with_notes: 0, unfit: 0 }
      }
    }]
  })
  if (!read.ok) throw new Error(read.reason)
  return read.document
})()

const figures = (fields: Record<string, unknown>) => ({
  stream: 0,
  from_leg: "A",
  to_leg: "B",
  listened: true,
  ptime_ms: 20,
  opaque: false,
  played: true,
  sent: 50,
  counted: 50,
  heard: 50,
  withheld: 0,
  waited_ms: 0,
  cut_ms: 0,
  cut: "normal",
  unheard: false,
  lost_ms: 0,
  lost: "normal",
  first_sent_ms: 1,
  first_heard_ms: 2,
  last_sent_ms: 981,
  ...fields
})

const leg = (name: string, fields: Record<string, unknown> = {}) => ({
  leg: name,
  local: name === "A" ? "127.0.0.2:40000" : "127.0.0.3:40002",
  sent: 50,
  heard: 50,
  heard_streams: 1,
  heard_foreign: 0,
  rtcp_sent: 3,
  rtcp_heard: 2,
  stated: ["127.0.0.1:30000"],
  reference_streams: 1,
  reference_packets: 50,
  unplayed: [],
  ended_before: [],
  ...fields
})

const media = {
  mode: "shape",
  audio: "synthetic",
  thresholds: { normal_up_to_ms: 200, failing_past_ms: 500 },
  figures: {
    legs: [
      leg("A"),
      leg("B", { unplayed: [[2, "its payload type 18 was not negotiated: the leg's offer and answer do not both list it (RFC 3264 §5.1)"]] })
    ],
    streams: [
      figures({ heard: 38, lost_ms: 240, lost: "degraded" }),
      figures({
        stream: 3,
        from_leg: "B",
        to_leg: undefined,
        heard: 0,
        cut_ms: 600,
        cut: "failing",
        unheard: true,
        first_heard_ms: undefined,
        withheld: 3
      })
    ]
  },
  findings: [],
  hops: [{ from: "127.0.0.2:40000", to: "127.0.0.1:30000", sent: 50, forwarded: 50, not_forwarded: 0, refused: 0 }]
}

const replay = (fields: Partial<CaseReplay> = {}): CaseReplay => ({
  campaign: "smoke",
  run: 7,
  lane: "media",
  session: "run21",
  dir: "/nowhere/smoke/run21/alice-calls-bob",
  startedAt: "2026-11-30T08:00:00.000Z",
  status: "pass",
  lines: [
    { name: "call", source: "interpreter", answer: "pass", message: null, detail: null, informative: false, waived: false },
    {
      name: "media-stream",
      source: "replay",
      answer: "pass",
      message: "stream 0, leg A to leg B: 50 sent, 50 counted, 38 heard; missed at the start 0 ms (normal): waited 0 ms past its due instant for an address, then cut 0 ms; lost after it 240 ms (degraded)",
      detail: null,
      informative: true,
      waived: false
    },
    { name: "relay", source: "sbc-relay", answer: "pass", message: "leg A: sent 50, taken 50", detail: null, informative: false, waived: false }
  ],
  media,
  pivotMedia: {
    streams: [
      { leg: "A", sender: "peer", observed: { group: 0, stream: 1 }, start: { step: "s3", after_us: 20_000 } },
      { leg: "B", sender: "sut", observed: { group: 0, stream: 0 }, start: { step: "s3", after_us: 20_000 } },
      { leg: "B", sender: "peer", observed: { group: 0, stream: 2 }, start: { step: "s3", after_us: 20_000 } },
      { leg: "B", sender: "peer", start: { step: "s3", after_us: 0 } }
    ]
  },
  ...fields
})

const read = readReplay(replay())
const layout = buildFlowsLayout(flows, { media: [captureMediaSet(flows), replayMediaSet(flows, read.streams)] })
const markup = renderToStaticMarkup(
  <CallMedia document={flows} groups={[0]} placements={layout.media.placements} replay={read} selected="replay:g0:s1" />
)

describe("a captured stream's row followed by the replay's outcome", () => {
  it("joins each captured stream to the replayed stream cut from it through its observed", () => {
    const rows = markup.split(`<tr class="media-replay`).slice(1)
    expect(rows).toHaveLength(4)
    expect(rows[0]).toContain("not played: a reference stream of the system")
    expect(rows[0]).not.toContain("not in the replay")
    expect(rows[1]).toContain("played")
    expect(rows[1]).toMatch(/^ selected"/)
    expect(rows[2]).toContain("not played: its payload type 18 was not negotiated")
    expect(rows[3]).toContain("not in the replay")
  })

  it("states each figure beside its band, the wait apart from the cut, the withheld and RTCP", () => {
    const played = markup.split(`<tr class="media-replay`)[2]!
    expect(played).toContain("sent 50 · counted 50 · heard 38")
    expect(played).toContain(`missed at start 0 ms <span class="tag media-band matched">normal</span> (wait 0 ms · cut 0 ms)`)
    expect(played).toContain(`lost after 240 ms <span class="tag media-band extra">degraded</span>`)
    expect(played).toContain("withheld 0")
    expect(played).toContain("RTCP sent 3 · heard 2")
  })

  it("says what differs from the capture as figures, never a bare verdict", () => {
    expect(markup).toContain("captured 50 pkt · sent 50 · heard 38 (−12) · missed at start 0 ms · lost 240 ms (captured 2 pkt lost)")
    expect(differenceText({ ...emptyDifference, missing: "capture" })).toBe("not in the capture")
    expect(markup).not.toMatch(/>(pass|fail)</)
  })

  it("follows no stream of a call the replay was not cut from", () => {
    const elsewhere = { ...read, streams: read.streams.map((one) => ({ ...one, observed: undefined })) }
    const other = renderToStaticMarkup(
      <CallMedia document={flows} groups={[0]} placements={layout.media.placements} replay={elsewhere} />
    )
    expect(other).not.toContain("media-replay")
  })

  it("leaves a page with no replay as it was", () => {
    const alone = renderToStaticMarkup(
      <CallMedia document={flows} groups={[0]} placements={buildFlowsLayout(flows).media.placements} />
    )
    expect(alone).not.toContain("media-replay")
    expect(alone).toContain(`<span class="tag media-fitness matched">fit</span>`)
  })

  it("names no colour of its own", () => {
    expect(markup).not.toMatch(/#[0-9a-fA-F]{3,8}\b|rgba?\(|hsl\(|style=/)
  })
})

const emptyDifference = {
  missing: undefined,
  capturedPackets: undefined,
  sent: undefined,
  heard: undefined,
  heardLessCaptured: undefined,
  startMs: undefined,
  capturedLost: undefined,
  lostMs: undefined
}

describe("a replay with no capture", () => {
  const alone = renderToStaticMarkup(<ReplayMedia read={read} shownAbove={new Set([0, 1, 2])} />)

  it("lists a stream with no captured counterpart in a row of its own, unheard and failing", () => {
    const own = alone.split("replay-streams")[1]!
    expect(own).toContain("3 · leg B · peer")
    expect(own).toContain(`<td><span class="tag media-band missing">failing</span></td>`)
    expect(own).toContain(
      `missed at start 600 ms <span class="tag media-band missing">failing</span> <span class="tag media-band extra">unheard</span> (wait 0 ms · cut 600 ms)`
    )
    expect(own).toContain("withheld 3")
    expect(own).not.toContain("0 · leg A · peer")
  })

  it("shows every stream where no capture is beside it", () => {
    const all = renderToStaticMarkup(<ReplayMedia read={read} />)
    expect(all).toContain("0 · leg A · peer")
    expect(all).toContain("1 · leg B · sut")
  })

  it("states the thresholds, the legs, the hops and the media lines in full", () => {
    expect(alone).toContain("normal ≤ 200 ms · degraded ≤ 500 ms · failing &gt; 500 ms")
    expect(alone).toContain("sent 3 · heard 2")
    expect(alone).toContain("stream 2: its payload type 18 was not negotiated")
    expect(alone).toContain("127.0.0.2:40000 → 127.0.0.1:30000")
    expect(alone).toContain("<code>media-stream</code> stream 0, leg A to leg B: 50 sent")
    expect(alone).toContain("<code>relay</code> leg A: sent 50, taken 50")
    expect(alone).not.toContain("<code>call</code>")
  })

  it("leaves out a report of another shape, saying why", () => {
    const odd = readReplay(replay({ media: { mode: "shape" } }))
    expect(odd.media).toBeUndefined()
    const page = renderToStaticMarkup(<ReplayMedia read={odd} />)
    expect(page).toContain("<li>media.json: no figures</li>")
    expect(page).toContain("<span>media none</span>")
  })
})

describe("the replay a page opens on", () => {
  const signalling = replay({ run: 9, lane: "signalling", media: null, pivotMedia: null })
  const older = replay({ run: 5 })
  const newer = replay({ run: 7 })

  it("is the latest of a lane that replayed media unless one is picked or the page is about a lane", () => {
    expect(pickedReplay([signalling, newer, older], undefined)).toBe(newer)
    expect(pickedReplay([signalling, newer, older], replayKey(older))).toBe(older)
    expect(pickedReplay([signalling, newer, older], undefined, "signalling")).toBe(signalling)
    expect(pickedReplay([], undefined)).toBeUndefined()
  })
})
