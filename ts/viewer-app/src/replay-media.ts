/**
 * A replay's media as the page states it: which replay a case's page opens
 * on and which a run's page shows, the replay read and joined to its
 * document's streams, a band as
 * a chip beside its figure and the thresholds it was cut at, what became of
 * a stream in words, and what differs from the capture as figures. A figure
 * is never a pass or a fail alone: its band says where it stands.
 */
import {
  readReplayMedia,
  type ReplayBand,
  type ReplayedStream,
  replayedStreams,
  type ReplayJudgedBy,
  type ReplayMedia,
  type ReplayOutcome,
  type ReplayThresholds,
  type StreamDifference
} from "@sip/viewer-core"
import type { MediaSummary } from "@sip/contracts/media-summary"
import type { CaseReplay, VerificationLine } from "./api.ts"

/** A bundle's media as written: its report, its document's media, and why either did not read; null or absent where it holds none. */
export interface BundleMedia {
  readonly media: unknown
  readonly pivotMedia: unknown
  readonly problem?: string | undefined
}

/** A replay read: its report and its document's streams joined to it; `media` undefined where its bundle holds no report that reads. */
export interface ReadReplay {
  readonly media: ReplayMedia | undefined
  readonly streams: readonly ReplayedStream[]
  readonly warnings: readonly string[]
}

/** A bundle's report and document read, each warning said. */
export const readReplay = (bundle: BundleMedia): ReadReplay => {
  const warnings: string[] = bundle.problem === undefined ? [] : [bundle.problem]
  const media = bundle.media === null || bundle.media === undefined ? undefined : readReplayMedia(bundle.media, warnings)
  const streams = media === undefined ? [] : replayedStreams({ media: bundle.pivotMedia }, media, warnings)
  return { media, streams, warnings }
}

/**
 * The media of a bundle a run's or a cell's detail carries (its `media.json`
 * beside its whole `pivot.json`); undefined where it holds no report and
 * states no problem with one, and the page shows no media.
 */
export const readDetailMedia = (
  detail: { readonly media?: unknown; readonly mediaProblem?: string | undefined; readonly pivot: unknown }
): ReadReplay | undefined => {
  if (detail.media === undefined && detail.mediaProblem === undefined) return undefined
  const pivot = detail.pivot
  const pivotMedia = typeof pivot === "object" && pivot !== null ? (pivot as Record<string, unknown>)["media"] : undefined
  return readReplay({ media: detail.media, pivotMedia, problem: detail.mediaProblem })
}

/** The key a replay is picked by: its campaign, run and lane. */
export const replayKey = (replay: Pick<CaseReplay, "campaign" | "run" | "lane">): string =>
  `${replay.campaign}/run${replay.run}/${replay.lane}`

/**
 * The replay a case's page opens on: the one `key` names, else the latest
 * whose bundle holds a media report (`replays` is newest first); none where
 * no replay holds one, and the page is the capture's alone.
 */
export const pickedReplay = (replays: readonly CaseReplay[], key: string | undefined): CaseReplay | undefined =>
  replays.find((replay) => replayKey(replay) === key) ?? replays.find((replay) => replay.media !== null)

/** The replay a run's page shows: the one whose cell is the run's own bundle, `bundle` with its links resolved. */
export const replayOfBundle = (replays: readonly CaseReplay[], bundle: string): CaseReplay | undefined =>
  replays.find((replay) => replay.dir === bundle)

/** The lines a replay's media is said by, in the cell's order. */
export const MEDIA_LINES: ReadonlySet<string> = new Set([
  "media",
  "media-mode",
  "media-stream",
  "media-leg",
  "media-rules",
  "relay",
  "planes"
])

/** The lines of `lines` that say a replay's media. */
export const mediaLines = (lines: readonly VerificationLine[]): readonly VerificationLine[] =>
  lines.filter((line) => MEDIA_LINES.has(line.name))

const BAND_TONE: Readonly<Record<ReplayBand | "unheard", string>> = {
  normal: "matched",
  degraded: "extra",
  failing: "missing",
  unheard: "extra"
}

/** A band's chip: its word and the tone class the site's tags take. */
export const bandChip = (band: ReplayBand | "unheard"): { readonly label: string; readonly tone: string } => ({
  label: band,
  tone: BAND_TONE[band]
})

/**
 * A cell's media summary as a chip: the most missed at a start and the worst
 * loss, `unheard` before them where a listener heard a stream of none, toned
 * by the summary's band; its tooltip the summary in words.
 */
export const summaryChip = (
  summary: MediaSummary
): { readonly label: string; readonly tone: string; readonly title: string } => {
  const figures = `cut ${summary.worstStartMs} · lost ${summary.worstLostMs}`
  const streams = `${summary.streams} stream${summary.streams === 1 ? "" : "s"}`
  return {
    label: summary.unheard > 0 ? `unheard ${summary.unheard} · ${figures}` : figures,
    tone: BAND_TONE[summary.band],
    title: `media ${summary.band}: over ${streams}, at most ${summary.worstStartMs} ms missed at a start, ` +
      `${summary.worstLostMs} ms lost after it` +
      (summary.unheard > 0 ? `, ${summary.unheard} heard by none` : "")
  }
}

/** The thresholds a band is read against, as the report states them; undefined where it states none. */
export const thresholdsText = (thresholds: ReplayThresholds | undefined): string | undefined =>
  thresholds === undefined
    ? undefined
    : `normal ≤ ${thresholds.normalUpToMs} ms · degraded ≤ ${thresholds.failingPastMs} ms · failing > ${thresholds.failingPastMs} ms`

/** The model a report's media is judged by, in words: `packets`, or `audio` and its playout depth. */
export const judgedByText = (judged: ReplayJudgedBy): string =>
  judged.by === "packets"
    ? "packets"
    : judged.playoutDepthMs === undefined
    ? "audio"
    : `audio · playout ${judged.playoutDepthMs} ms`

/** What became of a stream, in words; a reason is the report's own. */
export const outcomeText = (outcome: ReplayOutcome): string => {
  switch (outcome.kind) {
    case "judged":
      return outcome.figures.played ? "played" : "never played: no address stated before its media ended"
    case "not-played":
      return `not played: ${outcome.why}`
    case "ended-before-due":
      return "not played: its leg's media ended before it was due"
    case "reference":
      return "not played: a reference stream of the system"
    case "unaccounted":
      return `no single outcome: ${outcome.outcomes}`
    case "none":
      return "no outcome stated"
  }
}

const signed = (n: number): string => (n > 0 ? `+${n}` : n < 0 ? `−${-n}` : "±0")

/** What differs between a captured stream and its replay, as figures; one side missing said so. */
export const differenceText = (difference: StreamDifference): string => {
  if (difference.missing === "capture") return "not in the capture"
  if (difference.missing === "replay") return "not in the replay"
  return [
    `captured ${difference.capturedPackets} pkt`,
    `sent ${difference.sent}`,
    `heard ${difference.heard} (${signed(difference.heardLessCaptured ?? 0)})`,
    `missed at start ${difference.startMs} ms`,
    `lost ${difference.lostMs} ms (captured ${difference.capturedLost} pkt lost)`
  ].join(" · ")
}
