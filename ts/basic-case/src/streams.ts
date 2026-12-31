/**
 * The media of a basic call asking for it (`PCAP2TEST_PIVOT_V3.md` §12): each
 * party talks without a pause, one PCMU stream of 20 ms
 * packets (RFC 3551 §4.5.14) starting {@link TALK_AFTER_US} after its leg
 * learned the call was answered (the caller its 200, the callee its ACK), and
 * the system relays each party's stream to the other: on each leg a stream of
 * the system's as long, from the same instant, the reference of what that
 * party hears. The hold of such a call outlasts its streams by
 * {@link SILENT_MS}.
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

/** How long before the hang-up each party has sent its last packet, its first one's delay included, in ms. */
export const SILENT_MS = 50

/** How many packets each party sends in a call held `holdMs`: one at least. */
const packetsIn = (holdMs: number): number => Math.max(1, Math.floor((holdMs - SILENT_MS) * 1000 / PTIME_US))

/** The PCMU payload type (RFC 3551 §6). */
const PCMU = 0

/** The media clock ticks of one packet at 8 kHz. */
const TIMESTAMP_STEP = 160

/** One stream of `packets` of `sender` on `leg`, from `step`, named `ssrc`. */
const stream = (packets: number, leg: string, sender: "peer" | "sut", step: string, ssrc: number): CaseMedia.MediaStream => {
  const until = (packets - 1) * PTIME_US
  return {
    leg,
    sender,
    ssrc,
    start: { step, after_us: TALK_AFTER_US },
    span_us: until,
    packets,
    payload_types: [{ pt: PCMU, packets, from_us: 0, until_us: until }],
    interval_us_p50: PTIME_US,
    timestamp_step: TIMESTAMP_STEP,
    talkspurts: [{ from_us: 0, until_us: until }]
  }
}

/** The media of a call held `holdMs` whose legs `A` and `B` talk from `talks`: each party's stream, then the system's on each leg. */
export const streamsOf = (talks: Talks, holdMs: number): CaseMedia.CaseMedia => {
  const packets = packetsIn(holdMs)
  return {
    streams: [
      stream(packets, "A", "peer", talks.caller, 1),
      stream(packets, "B", "peer", talks.callee, 2),
      stream(packets, "A", "sut", talks.caller, 3),
      stream(packets, "B", "sut", talks.callee, 4)
    ]
  }
}
