/**
 * A replay's media on a case's page: each captured stream's row followed by
 * the replay's outcome for the stream cut from it, its figures beside their
 * bands, what differs from the capture; a replay with no capture listing its
 * streams alone; the replay a page opens on; and a page with no replay left
 * as it was.
 */
import { buildFlowsLayout, captureMediaSet, parseFlowsDocument, replayMediaSet, replayPlacement } from "@sip/viewer-core"
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it } from "vitest"
import type { CaseReplay } from "../src/api.ts"
import { CallMedia } from "../src/components/CallMedia.tsx"
import { ReplayMedia, ReplayPicker } from "../src/components/ReplayMedia.tsx"
import { ReplayOfBundle } from "../src/components/ReplaysOfCase.tsx"
import { SourceLadder } from "../src/components/SourcePane.tsx"
import { differenceText, pickedReplay, readReplay, replayKey, replayOfBundle } from "../src/replay-media.ts"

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

const flowsValue = {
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
}

const flows = (() => {
  const read = parseFlowsDocument(flowsValue)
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
    { name: "relay", source: "relay-collector", answer: "pass", message: "leg A: sent 50, taken 50", detail: null, informative: false, waived: false }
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

  it("selects a captured stream by the key of the set it is drawn in", () => {
    const picked = (setKey: string | undefined) =>
      renderToStaticMarkup(
        <CallMedia document={flows} groups={[0]} placements={layout.media.placements} setKey={setKey} selected="source:g0:s2" />
      )
    expect(picked("source")).toContain(`<tbody class="media-stream selected"`)
    expect(picked(undefined)).not.toContain(`<tbody class="media-stream selected"`)
  })

  it("says a stream with a listener that heard none of it was heard by none, and one with no listener so", () => {
    const heardByNone = renderToStaticMarkup(<ReplayMedia read={read} />)
    expect(heardByNone).toContain("leg B → heard by none")
    const unlistened = readReplay(replay({ media: { ...media, figures: { ...media.figures, streams: [figures({ stream: 3, from_leg: "B", to_leg: undefined, listened: false, heard: 0 })] } } }))
    const page = renderToStaticMarkup(<ReplayMedia read={unlistened} />)
    expect(page).toContain("leg B → no listener")
    expect(page).not.toContain("heard by none")
  })

  it("says why a stream the audio model left unverified was not, never that none heard it", () => {
    const why = "leg B's tape dropped 1 packets past its bound"
    const stream = figures({ stream: 3, from_leg: "B", to_leg: undefined, heard: 0, unverified: why })
    const unverified = readReplay(replay({ media: { ...media, judged_by: "audio", figures: { ...media.figures, streams: [stream] } } }))
    const page = renderToStaticMarkup(<ReplayMedia read={unverified} />)
    expect(page).toContain("leg B → not verified: leg B&#x27;s tape dropped 1 packets past its bound")
    expect(page).not.toContain("heard by none")
  })
})

describe("the case cut from the second of two calls", () => {
  const two = (() => {
    const call = (index: number) => ({
      call_id: `c-${index}@example.invalid`,
      msgs: [
        msg(index * 2_000_000, SIP_A, SIP_B, { kind: "request", method: "INVITE", uri: "sip:5551234@example.invalid", cseq: { seq: 1, method: "INVITE" } }),
        msg(index * 2_000_000 + 100_000, SIP_B, SIP_A, { kind: "response", status: 200, reason: "OK", cseq: { seq: 1, method: "INVITE" } })
      ]
    })
    const parsed = parseFlowsDocument({
      schema: 5,
      legs: [call(0), call(1)],
      groups: [0, 1].map((index) => ({
        legs: [index],
        t0_us: 1_000_000 + index * 2_000_000,
        media: { streams: [captured(0x10, { leg: index }), captured(0x20, { leg: index })], screening: { signalled: "read", fit: 2 } }
      }))
    })
    if (!parsed.ok) throw new Error(parsed.reason)
    return parsed.document
  })()
  const second = readReplay(replay({
    pivotMedia: { streams: [{ leg: "A", sender: "peer", observed: { group: 1, stream: 1 }, start: { step: "s3", after_us: 0 } }] },
    media: { ...media, figures: { ...media.figures, streams: [figures({ heard: 38 })] } }
  }))
  const page = renderToStaticMarkup(
    <CallMedia document={two} groups={[0, 1]} placements={buildFlowsLayout(two).media.placements} replay={second} />
  )
  const [first, cut] = page.split(`media · call group 1`)

  it("follows the second call's streams with the replay, the first call's rows unchanged", () => {
    expect(first).not.toContain("media-replay")
    const rows = cut!.split(`<tr class="media-replay`).slice(1)
    expect(rows).toHaveLength(2)
    expect(rows[0]).toContain("not in the replay")
    expect(rows[1]).toContain("sent 50 · counted 50 · heard 38")
  })
})

describe("the replay's streams the capture's table does not show", () => {
  const apart = (value: CaseReplay) => {
    const one = readReplay(value)
    return { one, markup: renderToStaticMarkup(<ReplayMedia read={one} placement={replayPlacement(flows, [0], one.streams)} />) }
  }

  it("lists a stream cut from a stream the call lacks, or a second cut from one, with why", () => {
    const { markup: page } = apart(replay({
      pivotMedia: {
        streams: [
          { leg: "A", sender: "peer", observed: { group: 0, stream: 1 }, start: { step: "s3", after_us: 0 } },
          { leg: "B", sender: "sut", observed: { group: 0, stream: 7 }, start: { step: "s3", after_us: 0 } },
          { leg: "B", sender: "peer", observed: { group: 0, stream: 2 }, start: { step: "s3", after_us: 0 } },
          { leg: "B", sender: "peer", observed: { group: 0, stream: 1 }, start: { step: "s3", after_us: 0 } }
        ]
      }
    }))
    const own = page.split("replay-streams")[1]!
    expect(own).toContain("1 · leg B · sut")
    expect(own).toContain("the capture shows no stream 7 in call 0")
    expect(own).toContain("3 · leg B · peer")
    expect(own).toContain("cut from stream 1 of call 0, shown there with stream 0")
    expect(own).not.toContain("0 · leg A · peer")
  })

  it("lists every stream of a report whose bundle states no replayed document's media, with a warning", () => {
    const { one, markup: page } = apart(replay({ pivotMedia: null }))
    expect(one.warnings).toEqual(["pivot.json: no media streams, so none of the report's 3 streams is joined to the capture"])
    const own = page.split("replay-streams")[1]!
    expect(own).toContain("0 · leg A · peer")
    expect(own).toContain("2 · leg B · peer")
    expect(own).toContain("3 · leg B · peer")
    expect(own).toContain("the replayed document states no such stream")
  })

  it("lists a stream the report states and the replayed document lacks", () => {
    const { markup: page } = apart(replay({ media: { ...media, figures: { ...media.figures, streams: [...media.figures.streams, figures({ stream: 9 })] } } }))
    expect(page).toContain("<li>media.json stream 9: the replayed document states no stream 9</li>")
    expect(page.split("replay-streams")[1]).toContain("9 · leg A · peer")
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
  const alone = renderToStaticMarkup(
    <ReplayMedia read={read} replay={replay()} placement={replayPlacement(flows, [0], read.streams)} />
  )

  it("lists a stream with no captured counterpart in a row of its own, not in the capture, unheard and failing", () => {
    const own = alone.split("replay-streams")[1]!
    expect(own).toContain("3 · leg B · peer")
    expect(own).toContain(`<span class="replay-apart">not in the capture</span>`)
    expect(own).toContain(`<td><span class="tag media-band missing">failing</span></td>`)
    expect(own).toContain(
      `missed at start 600 ms <span class="tag media-band missing">failing</span> <span class="tag media-band extra">unheard</span> (wait 0 ms · cut 600 ms)`
    )
    expect(own).toContain("withheld 3")
    expect(own).not.toContain("0 · leg A · peer")
  })

  it("shows every stream where no capture is beside it, saying of none that it is apart", () => {
    const all = renderToStaticMarkup(<ReplayMedia read={read} />)
    expect(all).toContain("0 · leg A · peer")
    expect(all).toContain("1 · leg B · sut")
    expect(all).not.toContain("replay-apart")
  })

  it("states the model the media is judged by beside its mode: packets where the report states none, else audio and its playout depth", () => {
    expect(alone).toContain("judged by <code>packets</code>")
    const byAudio = readReplay(replay({ media: { ...media, judged_by: "audio", playout_depth_ms: 120 } }))
    expect(renderToStaticMarkup(<ReplayMedia read={byAudio} />)).toContain("judged by <code>audio · playout 120 ms</code>")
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

  it("states the longest gap, the payload types, the events sent and heard where the report states them, and none where not", () => {
    const stated = {
      ...media,
      figures: {
        legs: [leg("A"), leg("B", { heard_events: [{ digit: 1, ended: true }, { ended: false, unexpected: true }] })],
        streams: [
          figures({
            heard: 38,
            lost_ms: 240,
            lost: "degraded",
            longest_lost_ms: 120,
            payload_types: [0, 101],
            events: [{ after_due_ms: 200, packets: 8, heard_packets: 8, digit: 1 }]
          })
        ]
      }
    }
    const page = renderToStaticMarkup(<ReplayMedia read={readReplay(replay({ media: stated }))} />)
    expect(page).toContain(`lost after 240 ms <span class="tag media-band extra">degraded</span> (longest gap 120 ms)`)
    expect(page).toContain("<span>payload types 0, 101</span>")
    expect(page).toContain("<span>DTMF 1 at 200 ms: 8 sent, 8 heard</span>")
    expect(page).toContain("the system&#x27;s · heard DTMF 1, an event not played (no end)")
    for (const absent of ["longest gap", "payload types", "DTMF", "RFC 4733"]) expect(alone).not.toContain(absent)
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
  const older = replay({ run: 5, dir: "/nowhere/smoke/run19/alice-calls-bob" })
  const newer = replay({ run: 7 })

  it("is the latest that replayed media unless one is picked, and none where no replay did", () => {
    expect(pickedReplay([signalling, newer, older], undefined)).toBe(newer)
    expect(pickedReplay([signalling, newer, older], replayKey(older))).toBe(older)
    expect(pickedReplay([signalling, newer, older], replayKey(signalling))).toBe(signalling)
    expect(pickedReplay([signalling], undefined)).toBeUndefined()
    expect(pickedReplay([], undefined)).toBeUndefined()
  })

  it("says in the picker why a replay holds no media", () => {
    const missing = replay({ run: 4, lane: "relay", media: null, pivotMedia: null, problem: "bundle not on disk" })
    const picker = renderToStaticMarkup(<ReplayPicker replays={[newer, signalling, missing]} picked={newer} onPick={() => undefined} />)
    expect(picker).toContain("signalling · run 9 · pass · no media")
    expect(picker).toContain("relay · run 4 · pass · bundle not on disk")
  })

  it("is, on a run's page, the replay of that run's own bundle, and nothing where none is", () => {
    expect(replayOfBundle([newer, older], older.dir)).toBe(older)
    expect(replayOfBundle([newer, older], "/nowhere/else")).toBeUndefined()
    const own = renderToStaticMarkup(<ReplayOfBundle replays={[newer, older]} bundle={older.dir} />)
    expect(own).toContain("replay · media · run 5")
    expect(own).not.toContain("run 7")
    expect(renderToStaticMarkup(<ReplayOfBundle replays={[newer, older]} bundle="/nowhere/else" />)).toBe("")
    expect(renderToStaticMarkup(<ReplayOfBundle replays={[]} bundle={older.dir} />)).toBe("")
  })
})

describe("a case's source pane", () => {
  const pane = (replays: readonly CaseReplay[]) =>
    renderToStaticMarkup(
      <SourceLadder
        source={{
          available: true,
          capture: "c.pcap",
          callGroups: [0],
          path: "/corpus/c.flows.json",
          document: flowsValue,
          legs: 1,
          window: { from: 0, legs: flowsValue.legs },
          cited: [],
          detail: ""
        }}
        pivot={undefined}
        flows={{ window: { from: 0, count: 1 }, beyond: 0, document: flowsValue, loading: false, error: undefined, onWindow: () => {} }}
        replays={replays}
      />
    )

  it("reads as the capture's alone where no replay of the case holds media", () => {
    const page = pane([replay({ media: null, pivotMedia: null }), replay({ run: 4, media: null, pivotMedia: null, problem: "bundle not on disk" })])
    expect(page).not.toContain("replay-picker")
    expect(page).not.toContain("replay-media")
    expect(page).not.toContain("media-replay")
    expect(page).not.toContain("fv-media-set-replay")
    expect(page).toBe(pane([]))
  })

  it("lists apart, with why, a stream cut from a captured stream another is shown under", () => {
    const twice = replay({
      pivotMedia: {
        streams: [
          { leg: "A", sender: "peer", observed: { group: 0, stream: 1 }, start: { step: "s3", after_us: 0 } },
          { leg: "B", sender: "peer", observed: { group: 0, stream: 1 }, start: { step: "s3", after_us: 0 } }
        ]
      }
    })
    const page = pane([twice])
    expect(page).toContain("replay-picker")
    const own = page.split("replay-streams")[1]!
    expect(own).toContain("1 · leg B · peer")
    expect(own).toContain("cut from stream 1 of call 0, shown there with stream 0")
    expect(own).not.toContain("0 · leg A · peer")
  })
})
