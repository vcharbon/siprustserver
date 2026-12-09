/** The run grid read page by page: the latest full runs first, earlier pages on demand, each fetched once the tab opens. */
import type { JSX } from "react"
import { useMemo, useState } from "react"
import { api, type CampaignGridPage, type CampaignQuery, useAsync } from "../api.ts"
import { grid as gridOf } from "../campaign-history.ts"
import { CampaignGrid } from "./CampaignGrid.tsx"

/** The pages read so far, oldest page first, as one page. */
const joined = (pages: readonly CampaignGridPage[]): CampaignGridPage => {
  const cases = new Map(pages.flatMap((page) => page.cases.map((c) => [c.caseId, c] as const)))
  const all = [...cases.values()].sort((a, b) => (a.caseId < b.caseId ? -1 : a.caseId > b.caseId ? 1 : 0))
  const position = new Map(all.map((c, at) => [c.caseId, at]))
  return {
    runs: [...new Set(pages.flatMap((page) => page.runs))].sort((a, b) => a - b),
    earlier: pages[0]?.earlier ?? false,
    lanes: [...new Set(pages.flatMap((page) => page.lanes))].sort(),
    cases: all,
    cells: pages.flatMap((page) =>
      page.cells.map((cell) => {
        const codes = all.map(() => "-")
        page.cases.forEach((c, at) => {
          codes[position.get(c.caseId)!] = cell.outcomes[at] ?? "-"
        })
        return { ...cell, outcomes: codes.join("") }
      })
    )
  }
}

export const CampaignGridPages = ({ capture, query, lanes, run, onCase }: {
  readonly capture: string
  readonly query: CampaignQuery
  readonly lanes: readonly string[]
  readonly run: number
  readonly onCase: (caseId: string) => void
}): JSX.Element => {
  const [earlier, setEarlier] = useState<readonly CampaignGridPage[]>([])
  const before = earlier[0]?.runs[0]
  const latest = useAsync(() => api.campaignGrid(capture, query), `${capture}|${query.env ?? ""}|${query.run ?? ""}`)
  const page = useMemo(() => (latest.state === "ok" ? joined([...earlier, latest.value]) : undefined), [latest, earlier])
  const grid = useMemo(() => (page === undefined ? undefined : gridOf(page, lanes)), [page, lanes])
  const more = () => {
    const oldest = before ?? (latest.state === "ok" ? latest.value.runs[0] : undefined)
    if (oldest === undefined) return
    void api.campaignGrid(capture, { env: query.env, before: oldest }).then((older) => setEarlier((now) => [older, ...now]))
  }
  if (latest.state === "loading") return <p className="muted">…</p>
  if (latest.state === "error") return <p className="cp-nok">{latest.message}</p>
  return (
    <>
      {page?.earlier === true && <button type="button" onClick={more}>earlier runs</button>}
      <CampaignGrid view={page!} grid={grid!} lanes={lanes} run={run} onCase={onCase} />
    </>
  )
}
