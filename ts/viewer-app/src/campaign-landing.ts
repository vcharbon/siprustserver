/**
 * A campaign landing as the summary reads it: the run read, the run compared
 * and, once they arrive, the full runs a failing check's streak is read over,
 * each result's lines read back off the line table it was keyed into. A line
 * read so states its name, answer and marks only: its source, message and
 * detail are the case read's.
 */
import type {
  Campaign,
  CampaignKeyedRun,
  CampaignLineKey,
  CampaignOverview,
  CampaignReplay,
  CampaignRun,
  CampaignStreaks,
  VerificationLine
} from "./api.ts"

/** `run` with each result's lines read off `table`, no check declared. */
export const hydrated = (table: readonly CampaignLineKey[], run: CampaignKeyedRun): CampaignRun => {
  const lines: VerificationLine[] = table.map((key) => ({ ...key, source: "", message: null, detail: null }))
  return {
    ...run,
    checked: {},
    lanes: run.lanes.map((lane) => ({
      ...lane,
      results: lane.results.map((result) => ({ ...result, lines: result.lines.map((at) => lines[at]!) }))
    }))
  }
}

/** The view the summary reads: the run read, the run compared and the streak runs, newest first, each once. */
export const summaryOf = (landing: CampaignOverview, streaks: CampaignStreaks | undefined): Campaign => {
  const read = [landing.run, landing.vs].flatMap((run) => (run === null ? [] : [hydrated(landing.lineTable, run)]))
  const earlier = streaks?.runs.map((run) => hydrated(streaks.lineTable, run)) ?? []
  const runs = [...new Map([...earlier, ...read].map((run) => [run.id, run])).values()].sort((a, b) => b.id - a.id)
  return { ...landing, runs }
}

/** The replay of each cell, by lane then case id. */
export const replaysOf = (landing: CampaignOverview): ReadonlyMap<string, ReadonlyMap<string, CampaignReplay>> => {
  const byLane = new Map<string, Map<string, CampaignReplay>>()
  for (const replay of landing.replays) {
    const lane = byLane.get(replay.lane) ?? new Map<string, CampaignReplay>()
    lane.set(replay.caseId, replay)
    byLane.set(replay.lane, lane)
  }
  return byLane
}
