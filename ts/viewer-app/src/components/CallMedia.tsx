/**
 * The media of the calls a ladder is about: per call its screening, and per
 * stream its verdict chip, its figures and its findings one line each. A row
 * picks its stream on the ladder above; the picked stream's figures open
 * under the table. A call with no media section, and a stream with no
 * packet, read `none`. With a replay on screen, each stream's row is
 * followed by the replay's outcome for the stream cut from it, which picks
 * that replay's stream on the ladder.
 */
import {
  type FlowsCallMedia,
  type FlowsDocument,
  type FlowsGroup,
  type FlowsMediaPlacement,
  type FlowsMediaStream,
  mediaStreamId,
  REPLAY_SET,
  replayedOf,
  spanText,
  ssrcText,
  worstFitness
} from "@sip/viewer-core"
import type { JSX } from "react"
import {
  directionText,
  elsewhereFindings,
  fitnessChip,
  gapsText,
  packetsText,
  payloadTypesText,
  startText,
  streamFindings
} from "../call-media.ts"
import type { ReadReplay } from "../replay-media.ts"
import { FindingList } from "./FindingList.tsx"
import { ReplayChip, ReplayFigures } from "./ReplayMedia.tsx"

const Chip = ({ fitness }: { fitness: FlowsMediaStream["screening"]["fitness"] }): JSX.Element => {
  const chip = fitnessChip(fitness)
  return <span className={`tag media-fitness ${chip.tone}`}>{chip.label}</span>
}

const placeText = (placement: FlowsMediaPlacement | undefined): string | undefined =>
  placement === undefined || placement.place.kind === "lane" ? undefined : placement.place.reason

/** The replay on screen's outcome for one captured stream, and how picking it selects the replay's stream. */
interface ReplayRow {
  readonly read: ReadReplay
  readonly group: number
  readonly selected: boolean
  readonly onSelect: (() => void) | undefined
}

const ReplayRowOf = ({ row, stream }: { row: ReplayRow; stream: FlowsMediaStream }): JSX.Element | null => {
  const media = row.read.media
  if (media === undefined) return null
  const replayed = replayedOf(row.read.streams, row.group, stream.index)
  return (
    <tr className={`media-replay${row.selected ? " selected" : ""}`} onClick={row.onSelect}>
      <td><ReplayChip replayed={replayed} /></td>
      <td colSpan={9}>
        <ReplayFigures replayed={replayed} media={media} captured={stream} />
      </td>
    </tr>
  )
}

const StreamRow = (
  { stream, placement, selected, onSelect, replay }: {
    stream: FlowsMediaStream
    placement: FlowsMediaPlacement | undefined
    selected: boolean
    onSelect: (() => void) | undefined
    replay: ReplayRow | undefined
  }
): JSX.Element => {
  const findings = streamFindings(stream)
  const unplaced = placeText(placement)
  return (
    <tbody className={`media-stream${selected ? " selected" : ""}`}>
      <tr onClick={onSelect} title={`${stream.src} → ${stream.dst} · SSRC ${ssrcText(stream.ssrc)}`}>
        <td><Chip fitness={stream.screening.fitness} /></td>
        <td>leg {stream.legIndex}</td>
        <td>{directionText(stream) ?? "—"}</td>
        <td className="mono">{payloadTypesText(stream)}</td>
        <td>{packetsText(stream.packets)}</td>
        <td>{stream.packets === 0 ? "none" : startText(stream)}</td>
        <td>{stream.lost} pkt</td>
        <td>{gapsText(stream)}</td>
        <td>{stream.telephoneEvents.length === 0 ? "none" : stream.telephoneEvents.length}</td>
        <td className="muted">{unplaced === undefined ? "" : unplaced}</td>
      </tr>
      {findings.length > 0 && (
        <tr className="media-findings">
          <td colSpan={10}><FindingList findings={findings} /></td>
        </tr>
      )}
      {replay !== undefined && <ReplayRowOf row={replay} stream={stream} />}
    </tbody>
  )
}

const Figure = ({ label, value }: { label: string; value: string }): JSX.Element => (
  <>
    <dt>{label}</dt>
    <dd>{value}</dd>
  </>
)

/** Every figure the document states of one stream, instants from the call's first message. */
export const StreamFigures = ({ stream }: { stream: FlowsMediaStream }): JSX.Element => (
  <dl className="media-figures" title="instants after the call's first message">
    <Figure label="source" value={stream.src} />
    <Figure label="destination" value={stream.dst} />
    <Figure label="SSRC" value={ssrcText(stream.ssrc)} />
    {stream.ssrcChange !== undefined && <Figure label="took over from" value={ssrcText(stream.ssrcChange)} />}
    <Figure label="leg · hop" value={`${stream.legIndex} · ${stream.hop}`} />
    <Figure label="description" value={`${stream.author ?? "—"} · states ${stream.announcedBy}`} />
    <Figure label="packets" value={packetsText(stream.packets)} />
    <Figure label="first · last" value={`+${spanText(stream.firstUs)} · +${spanText(stream.lastUs)}`} />
    <Figure label="start" value={startText(stream)} />
    {stream.payloadTypes.map((pt) => (
      <Figure
        key={pt.pt}
        label={`PT ${pt.pt}`}
        value={`${pt.packets} pkt · +${spanText(pt.firstUs)} to +${spanText(pt.lastUs)}`}
      />
    ))}
    {stream.intervals !== undefined && (
      <Figure
        label="interval p10 · p50 · p90 · p99 · max"
        value={[stream.intervals.p10, stream.intervals.p50, stream.intervals.p90, stream.intervals.p99, stream.intervals.max]
          .map(spanText).join(" · ")}
      />
    )}
    {stream.timestampStep !== undefined && <Figure label="timestamp step" value={String(stream.timestampStep)} />}
    <Figure label="lost · reordered" value={`${stream.lost} · ${stream.reordered}`} />
    {stream.captureDups > 0 && <Figure label="capture copies" value={String(stream.captureDups)} />}
    <Figure label="markers" value={stream.markersUs.length === 0 ? "none" : String(stream.markersUs.length)} />
    {stream.telephoneEvents.map((event) => (
      <Figure
        key={`event-${event.atUs}`}
        label={`RFC 4733 event +${spanText(event.atUs)}`}
        value={`${event.packets} pkt · RTP ts ${event.timestamp}`}
      />
    ))}
    {stream.gaps.map((gap) => (
      <Figure key={`gap-${gap.atUs}`} label={`gap until +${spanText(gap.atUs)}`} value={`${gap.silentMs} ms`} />
    ))}
    <Figure
      label="RTCP"
      value={stream.rtcp === undefined
        ? "none"
        : [
          `${stream.rtcp.packets} pkt`,
          stream.rtcp.types.length === 0 ? undefined : `types ${stream.rtcp.types.join(", ")}`,
          stream.rtcp.intervalUsP50 === undefined ? undefined : `p50 ${spanText(stream.rtcp.intervalUsP50)}`
        ].filter((part) => part !== undefined).join(" · ")}
    />
    <Figure label="pass-through" value={stream.screening.passThroughApplied ? "applied" : "no pair"} />
  </dl>
)

const CallScreening = ({ media }: { media: FlowsCallMedia }): JSX.Element => (
  <p className="media-call">
    <span>signalled <code>{media.signalled.replace("_", " ")}</code></span>
    <span>fit {media.fit}</span>
    <span>fit with notes {media.fitWithNotes}</span>
    <span>unfit {media.unfit}</span>
    {media.rtcpWithoutStream > 0 && <span>RTCP without stream {media.rtcpWithoutStream}</span>}
    {media.unreadable > 0 && <span>unreadable {media.unreadable}</span>}
  </p>
)

const CallSection = (
  { group, setKey, placements, selected, onSelect, replay }: {
    group: FlowsGroup
    setKey: string
    placements: ReadonlyMap<string, FlowsMediaPlacement>
    selected: string | undefined
    onSelect: ((streamId: string) => void) | undefined
    replay: ReadReplay | undefined
  }
): JSX.Element => {
  const media = group.media
  const streams = media?.streams ?? []
  const worst = worstFitness(streams.map((stream) => stream.screening.fitness))
  const idOf = (stream: FlowsMediaStream): string => mediaStreamId(setKey, group.index, stream.index)
  const replayIdOf = (stream: FlowsMediaStream): string => mediaStreamId(REPLAY_SET, group.index, stream.index)
  const cutHere = replay?.streams.some((one) => one.observed?.group === group.index) === true
  const replayRow = (stream: FlowsMediaStream): ReplayRow | undefined =>
    replay === undefined || !cutHere ? undefined : {
      read: replay,
      group: group.index,
      selected: replayIdOf(stream) === selected,
      onSelect: onSelect === undefined ? undefined : () => onSelect(replayIdOf(stream))
    }
  const picked = streams.find((stream) => idOf(stream) === selected)
  return (
    <section className="media-call-section">
      <h4>
        media · call group {group.index} <span className="count">{streams.length}</span>
        {worst !== undefined && <> <Chip fitness={worst} /></>}
      </h4>
      {media === undefined
        ? <p className="muted">none</p>
        : (
          <>
            <CallScreening media={media} />
            {media.elsewhere.length > 0 && <FindingList findings={elsewhereFindings(media.elsewhere)} />}
            {streams.length === 0
              ? <p className="muted">streams none</p>
              : (
                <table className="listing media-streams">
                  <thead>
                    <tr>
                      <th>verdict</th>
                      <th>leg</th>
                      <th>sends</th>
                      <th>PT</th>
                      <th>packets</th>
                      <th>start</th>
                      <th>lost</th>
                      <th>gaps</th>
                      <th>events</th>
                      <th>ladder</th>
                    </tr>
                  </thead>
                  {streams.map((stream) => (
                    <StreamRow
                      key={stream.index}
                      stream={stream}
                      placement={placements.get(idOf(stream))}
                      selected={idOf(stream) === selected}
                      onSelect={onSelect === undefined ? undefined : () => onSelect(idOf(stream))}
                      replay={replayRow(stream)}
                    />
                  ))}
                </table>
              )}
            {picked !== undefined && <StreamFigures stream={picked} />}
          </>
        )}
    </section>
  )
}

export interface CallMediaProps {
  readonly document: FlowsDocument
  /** The call groups listed, in this order; a group the document lacks is skipped. */
  readonly groups: readonly number[]
  /** Where the ladder placed each stream, by placement id. */
  readonly placements: readonly FlowsMediaPlacement[]
  /** The key of the set the document's streams are drawn in on the ladder; `capture` where none is given. */
  readonly setKey?: string | undefined
  readonly selected?: string | undefined
  readonly onSelect?: ((streamId: string) => void) | undefined
  /** The replay on screen, whose outcome follows each stream of a call it was cut from; none where no replay is. */
  readonly replay?: ReadReplay | undefined
}

export const CallMedia = (
  { document, groups, placements, setKey = "capture", selected, onSelect, replay }: CallMediaProps
): JSX.Element => {
  const byId = new Map(placements.map((placement) => [placement.id, placement]))
  const listed = groups.flatMap((index) => {
    const group = document.groups[index]
    return group === undefined ? [] : [group]
  })
  return (
    <div className="call-media">
      {listed.length === 0
        ? <p className="muted">media none</p>
        : listed.map((group) => (
          <CallSection
            key={group.index}
            group={group}
            setKey={setKey}
            placements={byId}
            selected={selected}
            onSelect={onSelect}
            replay={replay}
          />
        ))}
    </div>
  )
}
