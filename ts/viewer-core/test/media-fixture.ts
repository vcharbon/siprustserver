/**
 * A hand-written flows document of one answered call with media: a caller at
 * 192.0.2.10 dials 5551234 at 198.51.100.20 (RFC 5737 addresses), the 200 OK
 * at +100 ms, the BYE at +4 s; and a second call that carries no media.
 */
export const CALLER = "192.0.2.10:5060"
export const CALLEE = "198.51.100.20:5060"
const CALLER_RTP = "192.0.2.10:40000"
const CALLEE_RTP = "198.51.100.20:50000"
const T0 = 1_000_000

const message = (
  atUs: number,
  src: string,
  dst: string,
  summary: Record<string, unknown>
) => ({ ts_us: T0 + atUs, src, dst, hop: 0, retx: false, raw: "", summary })

const party = (tag: string | null) => ({ uri: "sip:5551234@example.invalid", tag })

const request = (method: string, seq: number, toTag: string | null) => ({
  kind: "request",
  method,
  uri: "sip:5551234@example.invalid",
  cseq: { seq, method },
  from: party("a1"),
  to: party(toTag)
})

const response = (status: number, reason: string, method: string, seq: number) => ({
  kind: "response",
  status,
  reason,
  cseq: { seq, method },
  from: party("a1"),
  to: party("b1")
})

const screening = (fitness: string, kinds: Record<string, number> = {}) => ({
  fitness,
  pass_through: "no_pair",
  ...(Object.keys(kinds).length === 0 ? {} : { kinds })
})

const rtp = (fields: Record<string, unknown>) => ({
  leg: 0,
  hop: 0,
  author: "caller",
  announced_by: "both",
  src: CALLEE_RTP,
  dst: CALLER_RTP,
  ssrc: 0x1000,
  packets: 100,
  first_us: 150_000,
  last_us: 3_900_000,
  payload_types: [{ pt: 0, packets: 100, first_us: 150_000, last_us: 3_900_000 }],
  sequence: { lost: 0, reordered: 0 },
  screening: screening("fit"),
  ...fields
})

/** Early media to the caller, with a payload type change, an RFC 4733 event and a gap. */
export const EARLY = rtp({
  ssrc: 0x2000,
  first_us: 60_000,
  after_answer_us: -40_000,
  payload_types: [
    { pt: 0, packets: 90, first_us: 60_000, last_us: 3_900_000 },
    { pt: 101, packets: 10, first_us: 2_000_000, last_us: 2_200_000 }
  ],
  telephone_events: [{ timestamp: 16_000, at_us: 2_000_000, packets: 10 }],
  gaps: [{ at_us: 3_000_000, silent_ms: 400 }],
  screening: screening("fit_with_notes", { "media-marker/missing": 2 })
})

/** The caller's stream after the answer: the callee's description states its destination; it took over SSRC 0x1111. */
export const AFTER = rtp({
  author: "callee",
  announced_by: "destination",
  src: CALLER_RTP,
  dst: CALLEE_RTP,
  ssrc: 0x3000,
  after_answer_us: 50_000,
  ssrc_change: 0x1111,
  sequence: { lost: 4, reordered: 1 },
  screening: screening("unfit", { "media-address/unstated": 3, "media-timestamp/step": 1 })
})

/** A stream the caller's description states the source of: sent by the caller. */
export const FROM_CALLER = rtp({ announced_by: "source", src: CALLER_RTP, dst: CALLEE_RTP, ssrc: 0x4000, first_us: 200_000 })

/** A stream with no author: its hop shows no initial INVITE. */
export const NO_AUTHOR = rtp({ author: undefined, ssrc: 0x5000, first_us: 300_000 })

/** A stream with no packet. */
export const SILENT = rtp({ ssrc: 0x6000, packets: 0, first_us: 400_000, last_us: 400_000, payload_types: [] })

export const mediaDocument = (streams: readonly unknown[] = [EARLY, AFTER, FROM_CALLER, NO_AUTHOR, SILENT]) => ({
  schema: 5,
  legs: [
    {
      call_id: "media-call@example.invalid",
      final_status: 200,
      terminated_by: "BYE",
      msgs: [
        message(0, CALLER, CALLEE, request("INVITE", 1, null)),
        message(50_000, CALLEE, CALLER, response(180, "Ringing", "INVITE", 1)),
        message(100_000, CALLEE, CALLER, response(200, "OK", "INVITE", 1)),
        message(110_000, CALLER, CALLEE, request("ACK", 1, "b1")),
        message(4_000_000, CALLER, CALLEE, request("BYE", 2, "b1")),
        message(4_010_000, CALLEE, CALLER, response(200, "OK", "BYE", 2))
      ]
    },
    {
      call_id: "quiet-call@example.invalid",
      final_status: 486,
      msgs: [
        message(5_000_000, CALLER, CALLEE, request("INVITE", 1, null)),
        message(5_010_000, CALLEE, CALLER, response(486, "Busy Here", "INVITE", 1)),
        message(5_020_000, CALLER, CALLEE, request("ACK", 1, "b1"))
      ]
    }
  ],
  groups: [
    {
      legs: [0],
      t0_us: T0,
      final_status: 200,
      media: {
        streams,
        screening: {
          signalled: "read",
          fit: 2,
          fit_with_notes: 1,
          unfit: 1,
          kinds: { "media-address/unstated": 3, "media-rtcp/sender-silent": 1 },
          elsewhere: { "media-rtcp/sender-silent": 1 }
        },
        rtcp_without_stream: 1
      }
    },
    { legs: [1], t0_us: T0 + 5_000_000, final_status: 486 }
  ]
})
