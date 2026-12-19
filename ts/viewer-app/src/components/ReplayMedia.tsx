/**
 * A replay's media beside the capture's: which replay of the case is on
 * screen, each stream's outcome and figures (each figure in ms beside its
 * band's chip, the thresholds in the head; the longest gap, the payload types
 * and the telephone events where the report states them), the legs'
 * endpoints and the events they heard, what the
 * system forwarded per hop, the media rules' findings, and the cell's media
 * lines in full. A stream the capture's table above already shows is not
 * listed again; every other one is, with why the table does not show it.
 */
import {
  eventName,
  eventText,
  type PlacedApart,
  type ReplayedStream,
  type ReplayHeardEvent,
  type ReplayPlacement,
  type ReplayLeg,
  type ReplayMedia as Report,
  replayTone,
  type ReplayBand,
  startMs,
  streamDifference
} from "@sip/viewer-core"
import type { JSX } from "react"
import type { CaseReplay } from "../api.ts"
import {
  bandChip,
  differenceText,
  judgedByText,
  mediaLines,
  outcomeText,
  type ReadReplay,
  replayKey,
  thresholdsText
} from "../replay-media.ts"
import { ANSWER_MARK, answerTone } from "../verification-lines.ts"
import { CopyChip } from "./CopyChip.tsx"
import { StatusChip } from "./VerificationLines.tsx"

/** A band as a chip, toned like a verdict tag. */
export const BandChip = ({ band }: { readonly band: ReplayBand | "unheard" }): JSX.Element => {
  const chip = bandChip(band)
  return <span className={`tag media-band ${chip.tone}`}>{chip.label}</span>
}

const legOf = (media: Report, leg: string | undefined): ReplayLeg | undefined =>
  leg === undefined ? undefined : media.legs.find((one) => one.leg === leg)

const listenerText = (
  figures: { readonly toLeg: string | undefined; readonly listened: boolean; readonly unverified?: string | undefined }
): string =>
  figures.unverified !== undefined
    ? `not verified: ${figures.unverified}`
    : figures.toLeg !== undefined
    ? `leg ${figures.toLeg}`
    : figures.listened
    ? "heard by none"
    : "no listener"

/** The figures of one stream's replay, a value per span: its outcome first, its bands beside their figures. */
export const ReplayFigures = (
  { replayed, media, captured }: {
    readonly replayed: ReplayedStream | undefined
    readonly media: Report
    /** The captured stream it was cut from, where the page shows one: what differs is said against it. */
    readonly captured?: { readonly packets: number; readonly lost: number } | undefined
  }
): JSX.Element => {
  if (replayed === undefined) return <span className="muted">not in the replay</span>
  const outcome = replayed.outcome
  const figures = outcome.kind === "judged" ? outcome.figures : undefined
  return (
    <span className="replay-figures">
      <span>{outcomeText(outcome)}</span>
      {figures !== undefined && (
        <>
          <span>{figures.opaque ? "opaque frames" : "decoded"}</span>
          <span>leg {figures.fromLeg} → {listenerText(figures)}</span>
          <span>sent {figures.sent} · counted {figures.counted} · heard {figures.heard}</span>
          <span title="missed at the start: the wait for an address, then the cut">
            missed at start {startMs(figures)} ms <BandChip band={figures.cut} />
            {figures.unheard && <> <BandChip band="unheard" /></>} (wait {figures.waitedMs} ms · cut {figures.cutMs} ms)
          </span>
          <span>
            lost after {figures.lostMs} ms <BandChip band={figures.lost} />
            {figures.longestLostMs !== undefined && <> (longest gap {figures.longestLostMs} ms)</>}
          </span>
          <span>withheld {figures.withheld}</span>
          {figures.payloadTypes !== undefined && <span>payload types {figures.payloadTypes.join(", ")}</span>}
          {(figures.events ?? []).map((event, at) => <span key={at}>{eventText(event)}</span>)}
          <span title="the legs' RTCP ports: the sender's sent, the listener's heard">
            RTCP sent {legOf(media, figures.fromLeg)?.rtcpSent ?? 0} · heard {legOf(media, figures.toLeg)?.rtcpHeard ?? 0}
          </span>
        </>
      )}
      {captured !== undefined && figures !== undefined && <span className="replay-differs">{differenceText(streamDifference(captured, replayed))}</span>}
    </span>
  )
}

/** The replay's chip of one stream: its tone where it was judged, else its outcome's word. */
export const ReplayChip = ({ replayed }: { readonly replayed: ReplayedStream | undefined }): JSX.Element =>
  replayed?.outcome.kind === "judged"
    ? <BandChip band={replayTone(replayed.outcome.figures)} />
    : <span className="tag media-band muted">{replayed === undefined ? "absent" : "not played"}</span>

const mediaNote = (replay: CaseReplay): string =>
  replay.problem !== undefined ? ` · ${replay.problem}` : replay.media === null ? " · no media" : ""

/** The replays of a case to pick from, the one on screen selected, each holding no media saying so or why. */
export const ReplayPicker = (
  { replays, picked, onPick }: {
    readonly replays: readonly CaseReplay[]
    readonly picked: CaseReplay | undefined
    readonly onPick: (key: string) => void
  }
): JSX.Element | null =>
  replays.length === 0 ? null : (
    <label className="replay-picker">
      <span className="muted">replay</span>
      <select value={picked === undefined ? "" : replayKey(picked)} onChange={(event) => onPick(event.target.value)}>
        {replays.map((replay) => (
          <option key={replayKey(replay)} value={replayKey(replay)}>
            {replay.lane} · run {replay.run} · {replay.status}{mediaNote(replay)}
          </option>
        ))}
      </select>
    </label>
  )

/** The telephone events a leg's endpoint heard, each by its digit, one no event sent answers and one whose end never arrived said so. */
const heardEventsText = (events: readonly ReplayHeardEvent[]): string =>
  `heard ${
    events.map((event) =>
      `${event.unexpected ? "an event not played" : eventName(event)}${event.ended ? "" : " (no end)"}`
    ).join(", ")
  }`

const LegsTable = ({ legs }: { readonly legs: readonly ReplayLeg[] }): JSX.Element => (
  <table className="listing media-streams replay-legs">
    <thead>
      <tr>
        <th>leg</th>
        <th>sent</th>
        <th>heard</th>
        <th>RTCP</th>
        <th>stated</th>
        <th>capture shows</th>
        <th>not played</th>
      </tr>
    </thead>
    <tbody>
      {legs.map((leg) => (
        <tr key={leg.leg} title={leg.local}>
          <td>leg {leg.leg}</td>
          <td>{leg.sent} pkt</td>
          <td>
            {leg.heard} pkt · {leg.heardStreams} src · {leg.heardForeign} the system's
            {leg.heardEvents !== undefined && <> · {heardEventsText(leg.heardEvents)}</>}
          </td>
          <td>sent {leg.rtcpSent} · heard {leg.rtcpHeard}</td>
          <td className="mono">{leg.stated.length === 0 ? "none" : leg.stated.join(", ")}</td>
          <td>{leg.referenceStreams} streams · {leg.referencePackets} pkt</td>
          <td>
            {leg.unplayed.length === 0 && leg.endedBefore.length === 0
              ? "none"
              : [
                ...leg.unplayed.map((one) => `stream ${one.stream}: ${one.why}`),
                ...leg.endedBefore.map((one) => `stream ${one}: ended before due`)
              ].join("; ")}
          </td>
        </tr>
      ))}
    </tbody>
  </table>
)

const HopsTable = ({ media }: { readonly media: Report }): JSX.Element => (
  <table className="listing media-streams replay-hops">
    <thead>
      <tr>
        <th>hop</th>
        <th>sent</th>
        <th>forwarded</th>
        <th>not forwarded</th>
        <th>refused</th>
      </tr>
    </thead>
    <tbody>
      {media.hops.map((hop) => (
        <tr key={`${hop.from}>${hop.to}`}>
          <td className="mono">{hop.from} → {hop.to}</td>
          <td>{hop.sent}</td>
          <td>{hop.forwarded}</td>
          <td>{hop.notForwarded}</td>
          <td>{hop.refused}</td>
        </tr>
      ))}
    </tbody>
  </table>
)

const StreamsTable = (
  { streams, media }: { readonly streams: ReadonlyArray<Pick<PlacedApart, "replayed"> & { readonly why?: string }>; readonly media: Report }
): JSX.Element => (
  <table className="listing media-streams replay-streams">
    <thead>
      <tr>
        <th>replay</th>
        <th>stream</th>
        <th>figures</th>
      </tr>
    </thead>
    <tbody>
      {streams.map(({ replayed: one, why }) => (
        <tr key={one.index}>
          <td><ReplayChip replayed={one} /></td>
          <td>
            {one.index} · leg {one.leg} · {one.sender}
            {why !== undefined && <> <span className="replay-apart">{why}</span></>}
          </td>
          <td><ReplayFigures replayed={one} media={media} /></td>
        </tr>
      ))}
    </tbody>
  </table>
)

export interface ReplayMediaProps {
  readonly read: ReadReplay
  /** The replay's lane, run, status, bundle and lines, its head; absent where the host shows them itself. */
  readonly replay?: CaseReplay | undefined
  /** Where the replay's streams sit beside the capture on the page; absent where no capture is beside it. */
  readonly placement?: ReplayPlacement | undefined
}

/** The replay on screen: its head, the streams the capture's table does not show and why, its legs, hops, findings and media lines. */
export const ReplayMedia = ({ read, replay, placement }: ReplayMediaProps): JSX.Element => {
  const { media, streams, warnings } = read
  const own = placement?.apart ?? streams.map((replayed) => ({ replayed }))
  const lines = replay === undefined ? [] : mediaLines(replay.lines)
  const thresholds = thresholdsText(media?.thresholds)
  return (
    <section className="media-call-section replay-media">
      {replay !== undefined && (
        <h4>
          replay · {replay.lane} · run {replay.run} <StatusChip status={replay.status} />
        </h4>
      )}
      <p className="media-call">
        {media === undefined
          ? <span>media none</span>
          : (
            <>
              <span>mode <code>{media.mode}</code></span>
              <span>judged by <code>{judgedByText(media.judgedBy)}</code></span>
              <span>audio <code>{media.audio}</code></span>
              <span>streams judged {media.streams.length}</span>
              {thresholds !== undefined && <span title="the listener quality's thresholds">{thresholds}</span>}
            </>
          )}
        {replay !== undefined && <CopyChip label="bundle" value={replay.dir} />}
      </p>
      {warnings.length > 0 && (
        <ul className="warnings">
          {warnings.map((warning) => <li key={warning}>{warning}</li>)}
        </ul>
      )}
      {media !== undefined && (
        <>
          {own.length > 0 && <StreamsTable streams={own} media={media} />}
          {media.legs.length > 0 && <LegsTable legs={media.legs} />}
          {media.hops.length > 0 && <HopsTable media={media} />}
          {media.findings.length > 0 && (
            <p className="media-call">
              {media.findings.map((one) => (
                <span key={`${one.rule}/${one.kind}/${one.charged}`} title={one.gates ? "a test's breach" : "a note"}>
                  <code>{one.rule}</code> {one.kind} ×{one.count} · {one.charged}
                </span>
              ))}
            </p>
          )}
        </>
      )}
      {lines.length > 0 && (
        <ul className="media-lines">
          {lines.map((line, at) => (
            <li key={at}>
              <span className={`cp-dot ${answerTone(line)}`} title={line.answer}>{ANSWER_MARK[line.answer]}</span>{" "}
              <code>{line.name}</code> {line.message ?? ""}
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
