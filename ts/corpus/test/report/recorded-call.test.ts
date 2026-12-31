/**
 * What code reads of a finished call from its bundle's files
 * (`recorded-call.ts`): when each party heard the other.
 */
import { expect, test } from "vitest"
import { RecordedCall } from "../../src/report/recorded-call.js"

/** The ACK of leg B, 100 ms into the case, which Bob's talk starts at. */
const ACK = JSON.stringify({
  at_us: 100_000,
  dir: "in",
  raw: "ACK sip:bob@192.0.2.20 SIP/2.0\r\nCall-ID: 1@192.0.2.10\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n",
  seq: 1,
  step: "s9"
})

/** Bob's stream as Alice heard it for 2 s, silent for her where `silences` says, each in ms after its start, its audio kept as `kept` says in the files `audio`. */
const called = (silences?: ReadonlyArray<readonly [number, number]>, kept?: Readonly<Record<string, unknown>>, audio: ReadonlyArray<string> = []) =>
  new RecordedCall({
    audio,
    recording: { B: ACK },
    pivot: { media: { streams: [{ leg: "B", sender: "peer", start: { step: "s9", after_us: 20_000 } }] } },
    media: {
      ...(kept === undefined ? {} : { audio_kept: { level: "all", max_bytes: 9000, dropped_streams: 0, ...kept } }),
      figures: {
        legs: [],
        streams: [{
          stream: 0,
          from_leg: "B",
          to_leg: "A",
          played: true,
          sent: 60,
          counted: 60,
          heard: 60,
          waited_ms: 0,
          cut_ms: 0,
          cut: "normal",
          lost_ms: 0,
          lost: "normal",
          first_heard_ms: 0,
          last_heard_ms: 1980,
          ...(silences === undefined ? {} : { silences })
        }]
      }
    }
  }, "a held call")

/** What Alice heard of it. */
const heard = (...told: Parameters<typeof called>) => called(...told).heard

test("a party that heard another without a break heard one stretch", () => {
  expect(heard()).toEqual([{ listener: "A", speaker: "B", from: 0.12, to: 2.1 }])
})

test("a hold cuts what the other party heard in two stretches", () => {
  expect(heard([[600, 1400]])).toEqual([
    { listener: "A", speaker: "B", from: 0.12, to: 0.72 },
    { listener: "A", speaker: "B", from: 1.52, to: 2.1 }
  ])
})

const FILE = "/runs/1/media/heard-by-A.wav"
const STRETCH = { listener: "A", speaker: "B", from: 0.12, to: 2.1 }
const KEPT = { file: "media/heard-by-A.wav", samples: 8000, rate: 8000 }
const CODEC = { why: "40 packet(s) of a codec", streams: [0] }
const BOUND = { why: "7 packet(s) past the bound", streams: [3] }

test("a stretch names the file of all that its listener received, and what the file lacks of it", () => {
  const said = (listener: Readonly<Record<string, unknown>>, audio: ReadonlyArray<string>) =>
    heard(undefined, { listeners: [{ leg: "A", ...listener }] }, audio)[0]
  expect(said({ audio: KEPT }, [FILE, "/runs/1/media/stream-0.wav"])).toEqual({ ...STRETCH, file: FILE })
  expect(said({ audio: KEPT, lacks: [CODEC, BOUND] }, [FILE])).toEqual({ ...STRETCH, file: FILE, lacks: CODEC.why })
  expect(said({ lacks: [CODEC, { why: "no room" }] }, [])).toEqual({ ...STRETCH, lacks: "40 packet(s) of a codec; no room" })
  expect(heard(undefined, {}, ["/runs/1/media/stream-0.wav"]), "a report of the streams alone").toEqual([STRETCH])
})

test("each party has its file and all that the file lacks, one that heard no stream too", () => {
  const audio = (...listeners: ReadonlyArray<Readonly<Record<string, unknown>>>) => called(undefined, { listeners }, [FILE]).audio
  expect(audio({ leg: "A", audio: KEPT }, { leg: "B", lacks: [CODEC, BOUND] })).toEqual([
    { listener: "A", file: FILE, lacks: [] },
    { listener: "B", lacks: [CODEC.why, BOUND.why] }
  ])
  expect(called().audio).toEqual([])
})

test("a file that is gone since is said to be, on the party and on what it heard", () => {
  const removed = called(undefined, { listeners: [{ leg: "A", audio: KEPT }] })
  expect(removed.audio).toEqual([{ listener: "A", lacks: [expect.stringContaining("was removed")] }])
  expect(removed.heard).toEqual([{ ...STRETCH, lacks: expect.stringContaining("was removed") }])
})

test("what a file lacks of no party's stream is said of the party, and of no stretch beside the file", () => {
  const ofSystem = { why: "50 packet(s) of the system's own" }
  const { audio, heard: [stretch] } = called(undefined, { listeners: [{ leg: "A", audio: KEPT, lacks: [ofSystem] }] }, [FILE])
  expect(audio).toEqual([{ listener: "A", file: FILE, lacks: [ofSystem.why] }])
  expect(stretch).toEqual({ ...STRETCH, file: FILE })
})
