/**
 * A replay's streams as the second set on the source ladder: each judged
 * stream on the lanes of the captured stream it was cut from, in the
 * capture's coordinates (its due instant, then the instants the report
 * states after it): where it started, where its listener first heard it,
 * where it stopped; a stream that never played, at its due instant. A stream
 * whose report states no instant has no row: nothing is guessed.
 */
import type { FlowsMediaDrawn, FlowsMediaSet, FlowsMediaSetEvent, FlowsMediaSetStream } from "./media-layout.ts"
import type { FlowsMediaStream } from "./media.ts"
import type { FlowsDocument } from "./parse.ts"
import { dueUs, type ReplayedStream, replayedOf } from "./replay-join.ts"
import { replayTone, type ReplayStream, startMs } from "./replay-media.ts"

/** The key a replay's set is drawn and picked by. */
export const REPLAY_SET = "replay"

/** The row of `kind` at `ms` after the due instant `dueAtUs`; none where the report states no instant. */
const rowAt = (
  dueAtUs: number,
  ms: number | undefined,
  row: Omit<FlowsMediaSetEvent, "atUs">
): readonly FlowsMediaSetEvent[] => (ms === undefined ? [] : [{ ...row, atUs: dueAtUs + ms * 1000 }])

const rowsOf = (figures: ReplayStream, dueAtUs: number): readonly FlowsMediaSetEvent[] => {
  if (!figures.played) {
    return rowAt(dueAtUs, 0, {
      kind: "unplayed",
      label: "never played",
      sublabel: `replay · leg ${figures.fromLeg} · owed ${figures.waitedMs} ms · ${figures.cut}`
    })
  }
  const started = [
    "replay",
    `leg ${figures.fromLeg}`,
    figures.waitedMs > 0 ? `waited ${figures.waitedMs} ms` : undefined,
    `${figures.sent} pkt sent`
  ].filter((part) => part !== undefined).join(" · ")
  const stopped = figures.lastSentMs === figures.firstSentMs ? undefined : figures.lastSentMs
  return [
    ...rowAt(dueAtUs, figures.firstSentMs, { kind: "start", label: "replay start", sublabel: started }),
    ...rowAt(dueAtUs, figures.firstHeardMs, {
      kind: "first-heard",
      label: "first heard",
      sublabel: `cut ${figures.cutMs} ms · missed ${startMs(figures)} ms · ${figures.cut}`
    }),
    ...rowAt(dueAtUs, stopped, {
      kind: "stop",
      label: "replay stop",
      sublabel: `${figures.heard} of ${figures.counted} heard · lost ${figures.lostMs} ms · ${figures.lost}`
    })
  ]
}

const drawnOf = (captured: FlowsMediaStream, replayed: ReplayedStream): FlowsMediaDrawn | undefined => {
  if (replayed.outcome.kind !== "judged") return undefined
  const figures = replayed.outcome.figures
  return { tone: replayTone(figures), events: rowsOf(figures, dueUs(captured, replayed)) }
}

/**
 * The judged streams of `replayed` cut from a stream of `document`, as a set
 * keyed {@link REPLAY_SET}: each placed by the captured stream it was cut
 * from, under that stream's group and index; of several cut from one, the
 * first ({@link replayedOf}), as the page's table shows it.
 */
export const replayMediaSet = (document: FlowsDocument, replayed: readonly ReplayedStream[]): FlowsMediaSet => ({
  key: REPLAY_SET,
  streams: replayed.flatMap((one): FlowsMediaSetStream[] => {
    const observed = one.observed
    const group = observed === undefined ? undefined : document.groups[observed.group]
    const captured = group?.media?.streams.find((stream) => stream.index === observed?.stream)
    const first = captured === undefined || group === undefined ? undefined : replayedOf(replayed, group.index, captured.index)
    const drawn = captured === undefined || first?.index !== one.index ? undefined : drawnOf(captured, one)
    if (group?.t0Us === undefined || captured === undefined || drawn === undefined) return []
    return [{ group: group.index, t0Us: group.t0Us, stream: captured, drawn }]
  })
})
