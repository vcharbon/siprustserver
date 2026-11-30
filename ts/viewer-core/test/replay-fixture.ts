/**
 * A hand-written replay of the media fixture's call (`media-fixture.ts`): the
 * replayed document's streams, each cut from a stream of group 0 but one an
 * authored case would state, and the `media.json` its cell wrote. Legs A
 * (alice, the caller) and B (bob).
 */

/** The replayed document: its media streams, in the order the report indexes them. */
export const replayPivot = () => ({
  media: {
    streams: [
      { leg: "A", sender: "peer", observed: { group: 0, stream: 1 }, start: { step: "s5", after_us: 50_000 } },
      { leg: "A", sender: "sut", observed: { group: 0, stream: 0 }, start: { step: "s3", after_us: -40_000 } },
      { leg: "B", sender: "peer", observed: { group: 0, stream: 2 }, start: { step: "s5", after_us: 100_000 } },
      { leg: "B", sender: "peer", start: { step: "s5", after_us: 0 } },
      { leg: "B", sender: "peer", observed: { group: 0, stream: 4 }, start: { step: "s9", after_us: 0 } }
    ]
  }
})

const stream = (fields: Record<string, unknown>) => ({
  stream: 0,
  from_leg: "A",
  to_leg: "B",
  listened: true,
  ptime_ms: 20,
  opaque: false,
  played: true,
  sent: 100,
  counted: 100,
  heard: 100,
  withheld: 0,
  waited_ms: 0,
  cut_ms: 0,
  cut: "normal",
  unheard: false,
  lost_ms: 0,
  lost: "normal",
  first_sent_ms: 2,
  first_heard_ms: 3,
  last_sent_ms: 1_982,
  ...fields
})

/** Alice's stream heard with a 240 ms loss (degraded), and an authored stream of Bob's none heard (failing, `unheard`). */
export const ALICE = stream({ heard: 88, cut_ms: 0, lost_ms: 240, lost: "degraded", first_heard_ms: 23 })
export const AUTHORED = stream({
  stream: 3,
  from_leg: "B",
  to_leg: undefined,
  sent: 30,
  counted: 30,
  heard: 0,
  cut_ms: 600,
  cut: "failing",
  unheard: true,
  first_heard_ms: undefined,
  last_sent_ms: 582,
  withheld: 4
})

const leg = (fields: Record<string, unknown>) => ({
  leg: "A",
  local: "127.0.0.2:40000",
  sent: 100,
  heard: 30,
  heard_streams: 1,
  heard_foreign: 0,
  rtcp_sent: 2,
  rtcp_heard: 1,
  stated: ["127.0.0.1:30000"],
  reference_streams: 1,
  reference_packets: 100,
  unplayed: [],
  ended_before: [],
  replaced: [],
  ...fields
})

export const replayReport = (streams: readonly unknown[] = [ALICE, AUTHORED]) => ({
  mode: "shape",
  audio: "synthetic",
  thresholds: { normal_up_to_ms: 200, failing_past_ms: 500 },
  figures: {
    legs: [
      leg({}),
      leg({
        leg: "B",
        local: "127.0.0.3:40002",
        sent: 30,
        heard: 88,
        stated: ["127.0.0.1:30002"],
        unplayed: [[2, "its payload type 18 was not negotiated: the leg's offer and answer do not both list it"]],
        ended_before: [4]
      })
    ],
    streams
  },
  findings: [{ rule: "media-marker", kind: "missing", gates: false, charged: "system", count: 2 }],
  hops: [{ from: "127.0.0.2:40000", to: "127.0.0.1:30000", sent: 100, forwarded: 96, not_forwarded: 4, refused: 0 }]
})
