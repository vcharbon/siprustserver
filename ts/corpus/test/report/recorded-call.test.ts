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

/** Bob's stream as Alice heard it for 2 s, silent for her where `silences` says, each in ms after its start. */
const heard = (silences?: ReadonlyArray<readonly [number, number]>) =>
  new RecordedCall({
    recording: { B: ACK },
    pivot: { media: { streams: [{ leg: "B", sender: "peer", start: { step: "s9", after_us: 20_000 } }] } },
    media: {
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
  }, "a held call").heard

test("a party that heard another without a break heard one stretch", () => {
  expect(heard()).toEqual([{ listener: "A", speaker: "B", from: 0.12, to: 2.1 }])
})

test("a hold cuts what the other party heard in two stretches", () => {
  expect(heard([[600, 1400]])).toEqual([
    { listener: "A", speaker: "B", from: 0.12, to: 0.72 },
    { listener: "A", speaker: "B", from: 1.52, to: 2.1 }
  ])
})
