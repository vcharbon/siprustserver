/**
 * A cell's media chip beside its dot, on the run's table of calls by lanes and
 * on a case's history: its figures toned by its band, nothing for a cell whose
 * `media` line sums nothing up; the band facets beside the statuses.
 */
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it } from "vitest"
import type { Campaign, CampaignResult, VerificationLine } from "../src/api.ts"
import { ALL_FILTERS, facets, NO_SELECTION } from "../src/campaign-facets.ts"
import { CampaignFailures } from "../src/components/CampaignFailures.tsx"
import { CaseHistory } from "../src/components/CaseHistory.tsx"
import { MediaChip } from "../src/components/MediaChip.tsx"
import { summaryChip } from "../src/replay-media.ts"

const mediaLine = (detail: Readonly<Record<string, unknown>> | null): VerificationLine => ({
  name: "media",
  source: "interpreter",
  answer: "pass",
  message: null,
  detail,
  informative: false,
  waived: false
})

const SUMMED = { worst_start_ms: 40, worst_lost_ms: 0, band: "normal", streams: 2, unheard: 0 }

const result = (caseId: string, lines: readonly VerificationLine[] | undefined): CampaignResult => ({
  caseId,
  outcome: "failure",
  status: "fail",
  cell: caseId,
  log: null,
  detail: null,
  checks: [{ anchor: "call", field: "cdr", expected: "x", seen: null, said: null, side: "sut" }],
  ...(lines === undefined ? {} : { lines })
})

const VIEW: Campaign = {
  capture: "campaign",
  title: null,
  env: null,
  envs: [],
  launch: null,
  own: null,
  saidLabel: "decision said",
  saidLog: "said-log",
  sides: ["sut"],
  lanes: ["lane-x", "lane-y"],
  cases: ["fam/one", "fam/two"].map((caseId) => ({
    caseId,
    ref: caseId,
    subcase: null,
    family: "fam",
    title: null,
    description: null,
    groups: [],
    tags: [],
    links: [],
    source: null
  })),
  runs: [{
    id: 1,
    env: null,
    startedAt: "2026-10-11T02:00:00.000Z",
    finishedAt: null,
    labels: [],
    checked: {},
    scope: null,
    selection: null,
    lanes: [
      ["lane-x", [result("fam/one", [mediaLine({ media: { ...SUMMED, worst_lost_ms: 240, band: "degraded" } })]), result("fam/two", undefined)]],
      ["lane-y", [result("fam/one", [mediaLine(null)]), result("fam/two", [mediaLine({ media: { ...SUMMED, band: "worse" } })])]]
    ].map(([lane, results], at) => ({
      lane: lane as string,
      runId: 10 + at,
      session: `run1${at}`,
      status: "done",
      detail: null,
      skipped: 0,
      excluded: [],
      results: results as CampaignResult[]
    }))
  }]
}

describe("a cell's media chip", () => {
  it("says the most missed at a start and the worst loss, toned by band, the summary its tooltip", () => {
    expect(summaryChip({ worstStartMs: 40, worstLostMs: 0, band: "normal", streams: 2, unheard: 0 })).toEqual({
      label: "cut 40 · lost 0",
      tone: "matched",
      title: "media normal: over 2 streams, at most 40 ms missed at a start, 0 ms lost after it"
    })
    expect(summaryChip({ worstStartMs: 600, worstLostMs: 0, band: "failing", streams: 1, unheard: 1 })).toMatchObject({
      label: "unheard 1 · cut 600 · lost 0",
      tone: "missing"
    })
  })

  it("is toned failing beside a failing line, whatever band its detail states", () => {
    const failing: VerificationLine = { ...mediaLine({ failures: [0], media: SUMMED }), answer: "fail" }
    const markup = renderToStaticMarkup(<MediaChip lines={[failing]} />)
    expect(markup).toContain('class="tag media-band cp-media missing"')
    expect(markup).not.toContain("matched")
    expect(markup).toContain('title="media failing:')
  })

  it("renders nothing for a cell with no line, no detail or a summary that does not read", () => {
    for (const lines of [undefined, [], [mediaLine(null)], [mediaLine({ media: { ...SUMMED, streams: "2" } })]]) {
      expect(renderToStaticMarkup(<MediaChip lines={lines} />)).toBe("")
    }
  })

  it("stands beside each cell's dot on the run's table, and the bands it sums up to are facets", () => {
    const f = facets(VIEW, 1, undefined, ALL_FILTERS, NO_SELECTION)
    expect(f.media).toEqual([{ band: "degraded", calls: 1 }])
    const html = renderToStaticMarkup(
      <CampaignFailures
        view={VIEW}
        facets={f}
        run={1}
        vs={undefined}
        lanes={VIEW.lanes}
        selected={NO_SELECTION}
        replays={new Map()}
        onToggle={() => {}}
        onCase={() => {}}
        onRun={() => {}}
      />
    )
    expect(html.match(/cp-media/g)).toHaveLength(1)
    expect(html).toContain('<span class="tag media-band cp-media extra" title="media degraded: over 2 streams')
    expect(html).toContain(">cut 40 · lost 240</span>")
    expect(html).toContain("<h2>Media</h2>")
    expect(html).toContain('class="cp-chip media-band extra"')
  })

  it("draws no media panel for a run whose lines sum nothing up", () => {
    const before: Campaign = {
      ...VIEW,
      runs: VIEW.runs.map((run) => ({
        ...run,
        lanes: run.lanes.map((lane) => ({ ...lane, results: lane.results.map((one) => ({ ...one, lines: [] })) }))
      }))
    }
    const html = renderToStaticMarkup(
      <CampaignFailures
        view={before}
        facets={facets(before, 1, undefined, ALL_FILTERS, NO_SELECTION)}
        run={1}
        vs={undefined}
        lanes={before.lanes}
        selected={NO_SELECTION}
        replays={new Map()}
        onToggle={() => {}}
        onCase={() => {}}
        onRun={() => {}}
      />
    )
    expect(html).not.toContain("media-band")
    expect(html).not.toContain("<h2>Media</h2>")
  })

  it("stands beside each run's verdict on a case's history", () => {
    const html = renderToStaticMarkup(
      <CaseHistory view={VIEW} total={VIEW.runs.length} caseId="fam/one" lanes={VIEW.lanes} onClose={() => {}} onDelta={() => {}} />
    )
    expect(html.match(/cp-media/g)).toHaveLength(1)
    expect(html).toContain(">cut 40 · lost 240</span>")
  })
})
