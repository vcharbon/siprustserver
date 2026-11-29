/**
 * A case's `media` (`PCAP2TEST_PIVOT_V3.md` §12), read off the flows
 * document's media of the case's call groups (ADR-0074 §7): each stream on a
 * vantage of the case, placed on that vantage's leg, its sender told from the
 * end that stated it, timed from its leg's signalling, every instant inside it
 * after its own first packet.
 *
 * A stream names no address: the anonymised flows document's addresses stay
 * in the flows document, and `observed` names the stream there. A stream at a
 * hop that is no vantage of the case, or whose stating end the capture does
 * not show, is no stream of a leg; the case says how many and where, never
 * silently.
 */
import type { Case, CaseMedia, Flow, Flows } from "@sip/contracts"

/** The flag a case carries for the streams of its call groups it places on no leg. */
export const MEDIA_OFF_THE_CUT = "media-streams-off-the-cut"

/** A vantage of the case: a flows leg's hop, the pivot leg it became, and what its actor did there. */
export interface MediaVantage {
  readonly origLeg: number
  readonly hop: number
  readonly pivotLeg: string
  readonly kind: "uac" | "uas"
}

/** What a stream's start reads of a step: its id, its leg and its observed instant. */
export type TimedStep = Pick<Flow.Step, "id" | "leg" | "observed">

export interface CaseMediaInput {
  readonly flows: Flows.FlowsDoc
  /** The call groups the case is cut from, as `case.source.call_groups` states them. */
  readonly groups: ReadonlyArray<number>
  readonly vantages: ReadonlyArray<MediaVantage>
  readonly steps: ReadonlyArray<TimedStep>
  /** The capture instant the steps' `observed.at_us` counts from. */
  readonly t0_us: number
}

export interface CaseMediaOut {
  /** Absent when no stream sits on a leg of the case. */
  readonly media?: CaseMedia.CaseMedia
  readonly flags: ReadonlyArray<Case.Flag>
}

type End = "caller" | "callee"

const other = (end: End): End => (end === "caller" ? "callee" : "caller")

/**
 * The end that sends `stream`: its description states its destination (it is
 * attached to the receiver's) unless only its source was stated (the sender's).
 */
const senderOf = (stream: Flows.Media.Stream): End | undefined =>
  stream.author === undefined ? undefined : stream.announced_by === "source" ? stream.author : other(stream.author)

/**
 * The spans between `stream`'s gaps, in its own instants: each gap ends at the
 * packet `at_us` after `silent_ms` of silence, so the span before it ends that
 * long before, to the millisecond.
 */
const talkspurts = (stream: Flows.Media.Stream): Array<{ from: number; until: number }> => {
  const gaps = stream.gaps ?? []
  const starts = [stream.first_us, ...gaps.map((g) => g.at_us)]
  const ends = [...gaps.map((g) => g.at_us - g.silent_ms * 1000), stream.last_us]
  return starts.map((from, i) => ({ from, until: Math.max(from, ends[i]!) }))
}

/** `stream`, sent by `sender` on `leg` and started `after_us` after `step`, in the pivot's terms. */
const shaped = (
  stream: Flows.Media.Stream,
  observed: CaseMedia.ObservedStream,
  leg: string,
  sender: "peer" | "sut",
  start: CaseMedia.StreamStart
): CaseMedia.MediaStream => {
  const after = (us: number) => us - stream.first_us
  return {
    leg,
    sender,
    observed,
    ssrc: stream.ssrc,
    ...(stream.ssrc_change !== undefined ? { replaces_ssrc: stream.ssrc_change } : {}),
    start,
    span_us: after(stream.last_us),
    packets: stream.packets,
    payload_types: stream.payload_types.map((p) => ({
      pt: p.pt,
      packets: p.packets,
      from_us: after(p.first_us),
      until_us: after(p.last_us)
    })),
    ...(stream.interval_us !== undefined ? { interval_us_p50: stream.interval_us.p50 } : {}),
    ...(stream.timestamp_step !== undefined ? { timestamp_step: stream.timestamp_step } : {}),
    talkspurts: talkspurts(stream).map((t) => ({ from_us: after(t.from), until_us: after(t.until) })),
    ...((stream.markers_us ?? []).length > 0 ? { markers_us: stream.markers_us!.map(after) } : {}),
    ...((stream.telephone_events ?? []).length > 0
      ? { telephone_events: stream.telephone_events!.map((e) => ({ at_us: after(e.at_us), packets: e.packets })) }
      : {}),
    ...(stream.rtcp !== undefined
      ? {
          rtcp: {
            packets: stream.rtcp.packets,
            ...(stream.rtcp.interval_us_p50 !== undefined ? { interval_us_p50: stream.rtcp.interval_us_p50 } : {})
          }
        }
      : {})
  }
}

/**
 * The step `at_us` (on the steps' axis) is timed from: the latest of `steps`
 * observed at or before it, else the earliest. `undefined` for a leg with no
 * observed step.
 */
const startOf = (steps: ReadonlyArray<TimedStep>, at_us: number): CaseMedia.StreamStart | undefined => {
  const observed = steps
    .flatMap((s) => (s.observed === undefined ? [] : [{ id: s.id, at_us: s.observed.at_us }]))
    .sort((a, b) => a.at_us - b.at_us)
  const before = observed.filter((s) => s.at_us <= at_us)
  const anchor = before.at(-1) ?? observed[0]
  return anchor === undefined ? undefined : { step: anchor.id, after_us: at_us - anchor.at_us }
}

/** The case's media, and the flag naming every stream of its groups it places on no leg. */
export const caseMedia = (input: CaseMediaInput): CaseMediaOut => {
  const { flows, steps, t0_us, vantages } = input
  const placed: Array<{ at_us: number; stream: CaseMedia.MediaStream }> = []
  const unplaced: Array<string> = []
  for (const group of input.groups) {
    const facts = flows.groups[group]
    for (const [index, stream] of (facts?.media?.streams ?? []).entries()) {
      const vantage = vantages.find((v) => v.origLeg === stream.leg && v.hop === stream.hop)
      const sender = senderOf(stream)
      const at_us = (facts?.t0_us ?? 0) + stream.first_us - t0_us
      const start =
        vantage === undefined ? undefined : startOf(steps.filter((s) => s.leg === vantage.pivotLeg), at_us)
      if (vantage === undefined || sender === undefined || start === undefined) {
        unplaced.push(`group ${group} stream ${index} (leg ${stream.leg} hop ${stream.hop})`)
        continue
      }
      const actorEnd: End = vantage.kind === "uac" ? "caller" : "callee"
      const side = sender === actorEnd ? "peer" : "sut"
      placed.push({ at_us, stream: shaped(stream, { group, stream: index }, vantage.pivotLeg, side, start) })
    }
  }
  placed.sort((a, b) => a.at_us - b.at_us)
  const flags: Array<Case.Flag> =
    unplaced.length === 0
      ? []
      : [
          {
            kind: MEDIA_OFF_THE_CUT,
            detail:
              `${unplaced.length} stream(s) of the case's call groups sit at a hop that is no vantage ` +
              `of the case, or at one that shows no initial INVITE, so on no leg: ${unplaced.join("; ")}`
          }
        ]
  return placed.length === 0 ? { flags } : { media: { streams: placed.map((p) => p.stream) }, flags }
}
