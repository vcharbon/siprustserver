/**
 * A stored campaign run in the pages' terms (`api.ts`): its header (labels
 * after its environment, branch and seed, then its components' commits), each
 * lane's results with what the lane did not run counted by status, and the
 * cases the runs ran or a tag left out, each described by the newest run that
 * compiled it. A case's objects are linked by the newest run whose seed left
 * links, on the config's link base where it states one.
 */
import { commitLabel } from "@sip/contracts/commit-label"
import { CampaignResults as Results } from "@sip/store"
import * as path from "node:path"
import { type CampaignCase, type CampaignLineKey, type CampaignResult, lineViewOf } from "./api.ts"
import type { CampaignRuns } from "./campaign-runs.ts"
import type { SitePack } from "./site-pack.ts"

/** What the views read of the pack: its sides, its decision's label and log, the family of a case. */
export type Facts = Pick<SitePack.CampaignFacts, "sides" | "saidLabel" | "saidLog" | "familyOf">

type Case = typeof CampaignCase.Type
type Result = typeof CampaignResult.Type
type LineKey = typeof CampaignLineKey.Type

/** A component's commit as a run label: `commitLabel`, null where no commit was taken (the label is left out). */
const short = (component: { readonly sha: string | null; readonly dirty: boolean | null }): string | null =>
  component.sha === null ? null : commitLabel(component)

/** What a run states of itself: its id, environment, times, header labels, scope and tag selection. */
export const headOf = (run: CampaignRuns.Header | CampaignRuns.Run) => {
  const components = run.lanes[0]?.components ?? []
  const labels = [
    ["env", run.env],
    ["branch", run.branch],
    ["seed", run.seed],
    ...run.labels,
    ...components.map((c) => [c.name, short(c)] as const)
  ].filter((pair): pair is readonly [string, string] => pair[1] !== null)
  return {
    id: run.id,
    env: run.env,
    startedAt: run.startedAt,
    finishedAt: run.finishedAt,
    labels: labels.map(([name, value]) => ({ name, value })),
    scope: run.scope,
    selection: run.selection
  }
}

/** A lane's row as the pages read it: its run, its bundle directory's name, its status. */
export const laneHeadOf = (lane: Omit<Results.Lane, "results">) => ({
  lane: lane.lane,
  runId: lane.runId,
  session: path.basename(lane.bundlePath),
  status: lane.status,
  detail: lane.detail
})

/** A result's fields beside its lines. */
const resultFieldsOf = (r: Results.Result) => ({
  caseId: r.caseId,
  outcome: Results.outcomeOf(r) as "pass" | "failure" | "error",
  cell: r.cell,
  log: r.log === null ? null : "records" in r.log ? { records: r.log.records } : { missing: r.log.missing },
  detail: r.errorDetail,
  status: Results.statusOf(r),
  ...(r.skipped !== null && Results.ranUnchecked(r.skipped) ? { unchecked: r.skipped } : {}),
  checks: r.checks,
  ...(r.attempts === undefined ? {} : { attempts: r.attempts })
})

/** A result with every line in full. */
export const resultOf = (r: Results.Result): Result => ({ ...resultFieldsOf(r), lines: r.verifications.map(lineViewOf) })

/** The line keys of a view: each distinct key once, a line read as its index. */
export const lineTable = () => {
  const entries: Array<LineKey> = []
  const at = new Map<string, number>()
  const indexOf = (line: Results.Result["verifications"][number]): number => {
    const key: LineKey = { name: line.name, answer: line.answer, informative: line.informative === true, waived: line.waived === true }
    const id = `${key.name}\u0000${key.answer}\u0000${key.informative}\u0000${key.waived}`
    const known = at.get(id)
    if (known !== undefined) return known
    entries.push(key)
    at.set(id, entries.length - 1)
    return entries.length - 1
  }
  return { entries, keyed: (r: Results.Result) => ({ ...resultFieldsOf(r), lines: r.verifications.map(indexOf) }) }
}

/** A lane with what it did not run counted by status, each result that ran as `shape` makes it. */
export const laneOf = <R>(lane: Results.Lane, shape: (r: Results.Result) => R) => {
  const ran = lane.results.filter((r) => Results.outcomeOf(r) !== "skipped")
  const notRun: Record<string, number> = {}
  for (const r of lane.results) {
    if (r.skipped === null || Results.ranUnchecked(r.skipped)) continue
    const status = Results.notRunOf(r.skipped)
    notRun[status] = (notRun[status] ?? 0) + 1
  }
  return {
    ...laneHeadOf(lane),
    skipped: lane.results.length - ran.length,
    excluded: lane.results.filter(Results.isExcluded).map((r) => ({ caseId: r.caseId, reason: r.skipped ?? "" })),
    notRun,
    results: ran.map(shape)
  }
}

/**
 * What the newest run in `runs` (newest first) that compiled `ref` says of it,
 * its objects linked by the newest run whose seed left links, on the link
 * `base` where stated; nothing where none compiled it.
 */
const describedOf = (
  ref: string,
  runs: ReadonlyArray<CampaignRuns.Run>,
  base: string | undefined
): Omit<Case, "caseId" | "ref" | "subcase" | "family"> => {
  const about = runs.find((r) => r.about[ref] !== undefined)?.about[ref]
  if (about === undefined) return { title: null, description: null, groups: [], tags: [], links: [], source: null }
  const linkOf = runs.find((r) => r.linkOf !== undefined)?.linkOf
  return {
    title: about.title,
    description: about.description,
    groups: about.groups,
    tags: about.tags,
    source: about.source,
    links: about.uses.map((used) => ({
      role: used.role,
      label: used.label,
      url: used.object === null || linkOf === undefined ? null : linkOf(used.object, base)
    }))
  }
}

/** The case `caseId` in the pack's terms `facts`, as `runs` (newest first) describe it. */
export const caseOf = (facts: Facts, caseId: string, runs: ReadonlyArray<CampaignRuns.Run>, base: string | undefined): Case => {
  const { ref, subcase } = Results.caseNameOf(caseId)
  return { caseId, ref, subcase: subcase ?? null, family: facts.familyOf(ref), ...describedOf(ref, runs, base) }
}

/** The cases `caseIds` names, each once, by case id, as `described` (newest first) describe them. */
export const describedCases = (
  facts: Facts,
  caseIds: Iterable<string>,
  described: ReadonlyArray<CampaignRuns.Run>,
  base: string | undefined
): ReadonlyArray<Case> =>
  [...new Set(caseIds)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).map((caseId) => caseOf(facts, caseId, described, base))

/** Every case a lane of `listed` ran or a tag left out, by case id, as `described` (newest first) describe it. */
export const casesOf = (
  facts: Facts,
  listed: ReadonlyArray<CampaignRuns.Run>,
  described: ReadonlyArray<CampaignRuns.Run>,
  base: string | undefined
): ReadonlyArray<Case> =>
  describedCases(
    facts,
    listed.flatMap((run) =>
      run.lanes.flatMap((lane) =>
        lane.results.filter((r) => Results.outcomeOf(r) !== "skipped" || Results.isExcluded(r)).map((r) => r.caseId)
      )
    ),
    described,
    base
  )

/** Every check each case `run` compiled makes, by case id. */
export const checkedOf = (run: CampaignRuns.Run) =>
  Object.fromEntries(
    Object.entries(run.about).flatMap(([ref, about]) =>
      Object.entries(about.checked).map(([subcase, list]) => [Results.caseIdOf(ref, subcase), list] as const)
    )
  )

export * as CampaignShape from "./campaign-shape.ts"
