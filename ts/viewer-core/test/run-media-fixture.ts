/**
 * A hand-written run of a basic call with media: its document (Alice's leg A
 * calls Bob's leg B, who answers; Alice hangs up), the recording its run wrote,
 * the streams its document states and the `media.json` its cell wrote.
 *
 * The steps, their recorded instants (µs from the run's start) and leg:
 * s1 INVITE A 0, s2 INVITE B 1 000, s3 200 B 20 000, s4 200 A 21 000,
 * s5 ACK A 21 500, s6 ACK B 22 000, s7 BYE A 700 000, s8 BYE B 701 000,
 * s9 200 B 701 500, s10 200 A 702 000.
 */
import { document, expectRequest, expectResponse, send } from "./documents.ts"

/** The run's document: leg A is uac1's, B is uas1's. */
export const runDocument = () =>
  document([
    send("s1", "A", "INVITE"),
    expectRequest("s2", "B", "INVITE"),
    send("s3", "B", "200"),
    expectResponse("s4", "A", 200, "OK"),
    send("s5", "A", "ACK"),
    expectRequest("s6", "B", "ACK"),
    send("s7", "A", "BYE"),
    expectRequest("s8", "B", "BYE"),
    send("s9", "B", "200"),
    expectResponse("s10", "A", 200, "OK")
  ])

const line = (seq: number, dir: "in" | "out", atUs: number, step: string, msg: Record<string, unknown>): string =>
  JSON.stringify({ seq, dir, at_us: atUs, step, msg })

const ok = (cseqMethod: string) => ({ status: 200, reason: "OK", "cseq-method": cseqMethod })

/** The recording: one file per leg, as a bundle keeps it. */
export const runRecording = (): Record<string, string> => ({
  A: [
    line(1, "out", 0, "s1", { method: "INVITE" }),
    line(2, "in", 21_000, "s4", ok("INVITE")),
    line(3, "out", 21_500, "s5", { method: "ACK" }),
    line(4, "out", 700_000, "s7", { method: "BYE" }),
    line(5, "in", 702_000, "s10", ok("BYE"))
  ].join("\n"),
  B: [
    line(1, "in", 1_000, "s2", { method: "INVITE" }),
    line(2, "out", 20_000, "s3", ok("INVITE")),
    line(3, "in", 22_000, "s6", { method: "ACK" }),
    line(4, "in", 701_000, "s8", { method: "BYE" }),
    line(5, "out", 701_500, "s9", ok("BYE"))
  ].join("\n")
})

/**
 * The streams the document states: Alice's from 20 ms after her 200 (s4),
 * the system's reference on her leg, Bob's from 20 ms after his ACK (s6), and
 * one of Bob's due at the 200 he sends to the BYE (s9).
 */
export const runPivotMedia = () => ({
  streams: [
    { leg: "A", sender: "peer", start: { step: "s4", after_us: 20_000 } },
    { leg: "A", sender: "sut", start: { step: "s4", after_us: 20_000 } },
    { leg: "B", sender: "peer", start: { step: "s6", after_us: 20_000 } },
    { leg: "B", sender: "peer", start: { step: "s9", after_us: 0 } }
  ]
})

/** One stream's figures as `media.json` states them, Alice's heard by Bob unless `fields` says otherwise. */
export const runStream = (fields: Record<string, unknown>) => ({
  stream: 0,
  from_leg: "A",
  to_leg: "B",
  listened: true,
  ptime_ms: 20,
  opaque: false,
  played: true,
  sent: 30,
  counted: 30,
  heard: 28,
  withheld: 0,
  waited_ms: 0,
  cut_ms: 0,
  cut: "normal",
  unheard: false,
  lost_ms: 40,
  lost: "normal",
  first_sent_ms: 1,
  first_heard_ms: 3,
  last_sent_ms: 582,
  ...fields
})

/** Alice's stream: 28 of 30 heard, 40 ms lost. */
export const ALICE_TALKS = runStream({})

/** Bob's stream: its start cut by 220 ms (degraded), heard in full after it. */
export const BOB_TALKS = runStream({
  stream: 2,
  from_leg: "B",
  to_leg: "A",
  heard: 19,
  counted: 30,
  cut_ms: 220,
  cut: "degraded",
  lost_ms: 0,
  first_sent_ms: 2,
  first_heard_ms: 225,
  last_sent_ms: 580
})

/** Bob's stream due at s9, which waited for an address until his leg's media ended. */
export const BOB_NEVER = runStream({
  stream: 3,
  from_leg: "B",
  to_leg: "A",
  played: false,
  sent: 0,
  counted: 0,
  heard: 0,
  waited_ms: 300,
  cut: "failing",
  unheard: true,
  lost_ms: 0,
  first_sent_ms: undefined,
  first_heard_ms: undefined,
  last_sent_ms: undefined
})

/** The cell's `media.json`, its streams `streams`. */
export const runReport = (streams: readonly unknown[] = [ALICE_TALKS, BOB_TALKS, BOB_NEVER]) => ({
  mode: "shape",
  audio: "synthetic",
  thresholds: { normal_up_to_ms: 200, failing_past_ms: 500 },
  figures: { legs: [], streams },
  findings: [],
  hops: []
})
