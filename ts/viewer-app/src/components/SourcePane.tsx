/**
 * The source panel: the capture a generated case was cut from, drawn
 * uninterpreted beside the pivot ladder.
 *
 * It is a TRIAGE view — the WHOLE capture by default, colour-coded by Call-ID
 * family, with the legs this case selected in full colour and the rest pale. A
 * case with no flows document says so; absence is an answer here, so nothing in
 * this pane treats it as an error.
 *
 * The capture is read a WINDOW of legs at a time, opening on the legs the case
 * cites: a capture of thousands of calls has a document no response carries.
 *
 * With a replay of the case on a lane that carried media, the replay picked
 * (the latest such, by default) is drawn as a second set of streams on the
 * captured ones' lanes, its outcome follows each captured stream it was cut
 * from, and the streams the table does not show (and why), its legs, hops and
 * media lines follow the table. With none, the pane is the capture's alone.
 */
import {
  buildFlowsLayout,
  CaptureLegend,
  captureMediaSet,
  captureSelection,
  FlowsLadder,
  parseFlowsDocument,
  replayMediaSet,
  replayPlacement,
  type FlowsRow,
  type PivotV3
} from "@sip/viewer-core"
import type { JSX } from "react"
import { useMemo, useState } from "react"
import { api, type CaseReplay, useAsync, type CaseSource } from "../api.ts"
import { mediaGroups } from "../call-media.ts"
import { useCaseFlows, type CaseFlows } from "../case-flows.ts"
import { pickedReplay, readReplay } from "../replay-media.ts"
import { CallMedia } from "./CallMedia.tsx"
import { useCaptureFilters } from "./capture-filters.ts"
import { ReplayMedia, ReplayPicker } from "./ReplayMedia.tsx"
import { WindowLine } from "./WindowLine.tsx"

/** No replay of the case: the page is the capture's alone. */
const NO_REPLAYS: readonly CaseReplay[] = []

export interface SourceLadderProps {
  readonly source: CaseSource
  readonly pivot: PivotV3 | undefined
  /** The window of the capture on screen, and how to move it. */
  readonly flows: CaseFlows
  /** The case's replays the store holds, newest first. */
  readonly replays?: readonly CaseReplay[] | undefined
}

export const SourceLadder = ({ source, pivot, flows, replays = NO_REPLAYS }: SourceLadderProps): JSX.Element => {
  const [selected, setSelected] = useState<FlowsRow | undefined>(undefined)
  const [stream, setStream] = useState<string | undefined>(undefined)
  const [groupsOnly, setGroupsOnly] = useState(false)
  const [replayKey, setReplayKey] = useState<string | undefined>(undefined)
  const filters = useCaptureFilters()
  const read = useMemo(() => parseFlowsDocument(flows.document), [flows.document])
  const selection = useMemo(() => (pivot ? captureSelection(pivot) : undefined), [pivot])
  const picked = pickedReplay(replays, replayKey)
  const replay = useMemo(() => (picked === undefined ? undefined : readReplay(picked)), [picked])
  const layout = useMemo(
    () =>
      read.ok
        ? buildFlowsLayout(read.document, {
          groups: source.callGroups,
          restrictToGroups: groupsOnly,
          selection,
          legs: filters.legs.value,
          sockets: filters.sockets.value,
          title: source.capture ?? "capture source",
          media: [
            captureMediaSet(read.document),
            ...(replay === undefined ? [] : [replayMediaSet(read.document, replay.streams)])
          ]
        })
        : undefined,
    [read, source, selection, groupsOnly, filters.legs.value, filters.sockets.value, replay]
  )
  const groups = useMemo(
    () => (layout === undefined || !read.ok ? [] : mediaGroups(source.callGroups, read.document, layout)),
    [layout, read, source.callGroups]
  )
  const placement = useMemo(
    () => (replay === undefined || !read.ok ? undefined : replayPlacement(read.document, groups, replay.streams)),
    [replay, read, groups]
  )
  if (!read.ok) return <p className="error">{source.path}: {read.reason}</p>
  return (
    <section className="source-pane">
      <p className="muted path">{source.path}</p>
      {layout && (
        <>
          <p className="muted">
            {layout.subtitle}
            {source.callGroups.length > 0 && ` · case call groups ${source.callGroups.join(", ")}`}
          </p>
          <label className="source-toggle">
            <input
              type="checkbox"
              checked={groupsOnly}
              onChange={(event) => setGroupsOnly(event.target.checked)}
              disabled={source.callGroups.length === 0}
            />
            <span title="off: the whole capture">case groups only</span>
          </label>
          {picked !== undefined && <ReplayPicker replays={replays} picked={picked} onPick={setReplayKey} />}
          <WindowLine window={{ ...flows.window, beyond: flows.beyond, total: source.legs, onWindow: flows.onWindow }} />
          {flows.error !== undefined && <p className="error">{flows.error}</p>}
          <CaptureLegend
            layout={layout}
            sockets={filters.sockets.value}
            onToggleSocket={filters.sockets.onToggle}
            legs={filters.legs.value}
            onToggleLeg={filters.legs.onToggle}
            selectedTag={filters.tag.value}
            onSelectTag={(tag) => (tag === filters.tag.value ? filters.tag.onClear() : filters.tag.onSelect(tag))}
          />
          {layout.warnings.length > 0 && (
            <ul className="warnings">
              {layout.warnings.slice(0, 6).map((warning) => <li key={warning}>{warning}</li>)}
            </ul>
          )}
          <div className="ladder-scroll">
            <FlowsLadder
              layout={layout}
              selectedId={selected?.id}
              onSelect={(row) => setSelected(row)}
              selectedTag={filters.tag.value}
              onSelectTag={(tag) => (tag === filters.tag.value ? filters.tag.onClear() : filters.tag.onSelect(tag))}
              legs={filters.legs.value}
              onToggleLeg={filters.legs.onToggle}
              selectedStream={stream}
              onSelectStream={(id) => setStream(id === stream ? undefined : id)}
            />
          </div>
          <CallMedia
            document={read.document}
            groups={groups}
            placements={layout.media.placements}
            selected={stream}
            onSelect={(id) => setStream(id === stream ? undefined : id)}
            replay={replay}
          />
          {replay !== undefined && <ReplayMedia read={replay} replay={picked} placement={placement} />}
        </>
      )}
      <h3>
        {selected
          ? `raw · leg ${selected.legIndex} msg ${selected.message.msgIndex}${
            selected.stepId === undefined
              ? selected.selected ? "" : " · not this case's"
              : ` · step ${selected.stepId}`
          }`
          : "raw"}
      </h3>
      <pre className="raw">
        {selected?.message.raw === undefined || selected.message.raw === ""
          ? "—"
          : selected.message.raw}
      </pre>
    </section>
  )
}

/** The ladder over the window this case opens on: one read of the source, then windows. */
const Windowed = (
  { id, variant, source, pivot, replays }: {
    id: string
    variant: string
    source: CaseSource
    pivot: PivotV3 | undefined
    replays: readonly CaseReplay[]
  }
): JSX.Element => {
  const flows = useCaseFlows(id, variant, source)
  return <SourceLadder source={source} pivot={pivot} flows={flows} replays={replays} />
}

export const SourcePane = (
  { id, variant, pivot, caseKey }: {
    id: string
    variant: string
    pivot: PivotV3 | undefined
    /** The case's key, its replays are found by; none lists no replay. */
    caseKey?: string | undefined
  }
): JSX.Element => {
  const source = useAsync(() => api.caseSource(id, variant), `${id}#${variant}#source`)
  const found = useAsync(
    () => (caseKey === undefined ? Promise.resolve({ caseKey: "", replays: NO_REPLAYS }) : api.caseReplays(caseKey)),
    `${caseKey ?? ""}#replays`
  )
  const replays = found.state === "ok" ? found.value.replays : NO_REPLAYS
  if (source.state === "loading") return <p className="muted">loading…</p>
  if (source.state === "error") return <p className="error">{source.message}</p>
  if (!source.value.available) {
    return (
      <p className="muted">
        source not available — {source.value.detail}.
      </p>
    )
  }
  return (
    <>
      {found.state === "error" && <p className="error">replays: {found.message}</p>}
      <Windowed id={id} variant={variant} source={source.value} pivot={pivot} replays={replays} />
    </>
  )
}
