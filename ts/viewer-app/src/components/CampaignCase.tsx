/**
 * One case opened from the summary: its ref's runs read (the delta's run among
 * them whatever its age), then its history as a drawer and, where a delta is
 * on screen, that run's delta of it as a modal. The page's start of a run is
 * the landing's.
 */
import { campaignCaseRef } from "@sip/viewer-core/routes"
import type { JSX } from "react"
import { useMemo } from "react"
import { api, type Campaign, useAsync } from "../api.ts"
import { CaseHistory } from "./CaseHistory.tsx"
import { CheckDelta } from "./CheckDelta.tsx"

/** The most runs a case's read asks for: the server's own cap. */
const CASE_RUNS = 60

export const CampaignCase = ({ landing, caseId, lanes, delta, onClose, onDelta, onCloseDelta }: {
  readonly landing: Pick<Campaign, "capture" | "env" | "cases" | "launch">
  readonly caseId: string
  readonly lanes: readonly string[]
  readonly delta: { readonly run: number; readonly lane: string } | undefined
  readonly onClose: () => void
  readonly onDelta: (run: number, lane: string) => void
  readonly onCloseDelta: () => void
}): JSX.Element => {
  const ref = landing.cases.find((c) => c.caseId === caseId)?.ref ?? campaignCaseRef(caseId)
  const read = useAsync(
    () => api.campaignCase(landing.capture, ref, { env: landing.env ?? undefined, run: delta?.run, limit: CASE_RUNS }),
    `${landing.capture}|${landing.env ?? ""}|${ref}|${delta?.run ?? ""}`,
    true
  )
  const view = useMemo(() => (read.state === "ok" ? { ...read.value, launch: landing.launch } : undefined), [read, landing.launch])
  if (view === undefined) {
    return (
      <aside className="cp-drawer">
        <button type="button" className="cp-close" onClick={onClose}>✕</button>
        <p className={read.state === "error" ? "cp-nok" : "muted"}>{read.state === "error" ? read.message : "…"}</p>
      </aside>
    )
  }
  return (
    <>
      <CaseHistory view={view} total={view.total} caseId={caseId} lanes={lanes} onClose={onClose} onDelta={onDelta} />
      {delta !== undefined && <CheckDelta view={view} caseId={caseId} run={delta.run} lane={delta.lane} onClose={onCloseDelta} />}
    </>
  )
}
