/**
 * The media of a basic call asking for it (`PCAP2TEST_PIVOT_V3.md` §12): each
 * party talks for {@link TALK_US} without a pause, one PCMU stream of 20 ms
 * packets (RFC 3551 §4.5.14) starting {@link TALK_AFTER_US} after its leg
 * learned the call was answered (the caller its 200, the callee its ACK), and
 * the system relays each party's stream to the other: on each leg a stream of
 * the system's as long, from the same instant, the reference of what that
 * party hears. The hold of such a call outlasts its streams
 * (`shapes.ts`).
 */
import type { CaseMedia } from "@sip/contracts"

/** The steps each leg's party talks from: the caller's 200, the callee's ACK. */
export interface Talks {
  readonly caller: string
  readonly callee: string
}

/** The packet time, in µs. */
const PTIME_US = 20_000

/** How long after its step a party starts talking, in µs. */
export const TALK_AFTER_US = 20_000

/** How many packets each party sends. */
export const STREAM_PACKETS = 30

/** How long each party talks, in µs: its packets at the packet time. */
export const TALK_US = STREAM_PACKETS * PTIME_US

/** The PCMU payload type (RFC 3551 §6). */
const PCMU = 0

/** The media clock ticks of one packet at 8 kHz. */
const TIMESTAMP_STEP = 160

/** One stream of `sender` on `leg`, from `step`, named `ssrc`. */
const stream = (leg: string, sender: "peer" | "sut", step: string, ssrc: number): CaseMedia.MediaStream => {
  const until = TALK_US - PTIME_US
  return {
    leg,
    sender,
    ssrc,
    start: { step, after_us: TALK_AFTER_US },
    span_us: until,
    packets: STREAM_PACKETS,
    payload_types: [{ pt: PCMU, packets: STREAM_PACKETS, from_us: 0, until_us: until }],
    interval_us_p50: PTIME_US,
    timestamp_step: TIMESTAMP_STEP,
    talkspurts: [{ from_us: 0, until_us: until }]
  }
}

/** The media of a call whose legs `A` and `B` talk from `talks`: each party's stream, then the system's on each leg. */
export const streamsOf = (talks: Talks): CaseMedia.CaseMedia => ({
  streams: [
    stream("A", "peer", talks.caller, 1),
    stream("B", "peer", talks.callee, 2),
    stream("A", "sut", talks.caller, 3),
    stream("B", "sut", talks.callee, 4)
  ]
})
