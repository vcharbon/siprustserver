/**
 * The claims of a cell that nothing on its lane answers (upstream ADR-0060
 * appendix §4), every cell's, whether its document states them or its case
 * source or its compiled case adds them beside it ({@link unansweredOf}):
 * `call-records` is answered on every lane that runs (its judge over a
 * simulated cell's exports, and over the records the `call-records`
 * collector gathers on a hosted lane); any other claim is answered on a
 * lane by the collector of its name the lane wires ({@link requestedOn}), a
 * pack's own on a lane with the part it needs. Where a claim's collector is
 * `required` on the rig path and the lane does not wire it, the lane's batch
 * is refused before any call ({@link requiredUnansweredOf}); otherwise the
 * claim is not requested, and a cell whose every check passed is skipped
 * naming it ({@link notRequestedOf}), never a pass.
 *
 * Every cell's call records are judged, whatever its document claims, so a
 * hosted lane on which the required `call-records` collector is not wired
 * refuses its batch before any call ({@link callRecordsUnwiredOf}), but a
 * standing lane whose records the rig reads none of: there each judged cell
 * holds an informative `call-records` line saying why ({@link recordsLineOf}),
 * which decides nothing.
 */
import { type Pivot, Postcondition, Verification } from "@sip/contracts"
import { Collector, CollectorPlan, type LaneView, type RigPath } from "@sip/rig"
import { type Cell, type CellResult, withCollected } from "./cell.js"
import * as Results from "@sip/store/campaign-results"

/**
 * The collectors of every claim a cell states, nothing on a lane answering
 * them, sorted: the claims `document` states (`Postcondition.statedClaims`)
 * and those `beside` it, but `call-records`, which every lane answers.
 */
export const unansweredOf = (
  document: Pivot.PivotV3,
  beside: Readonly<Record<string, unknown>> = {}
): ReadonlyArray<string> => {
  const stated = [...Object.keys(Postcondition.statedClaims(document.postconditions)), ...Object.keys(beside)]
  return [...new Set(stated)].filter((name) => name !== Postcondition.CALL_RECORDS).sort()
}

/** `cell` on a lane wiring the collectors `wired`, by name: its claims none of them answers. */
export const requestedOn = <C extends Cell>(cell: C, wired: ReadonlySet<string>): C => {
  if (cell.notRequested === undefined) return cell
  const { notRequested, ...rest } = cell
  const left = notRequested.filter((name) => !wired.has(name))
  return (left.length === 0 ? rest : { ...rest, notRequested: left }) as C
}

/**
 * Why `cell`, its every check passed on `lane`, is not a pass, or
 * `undefined`: a claim of a collector no part of the lane answers.
 */
export const notRequestedOf = (lane: string, cell: Cell): string | undefined =>
  cell.notRequested === undefined || cell.notRequested.length === 0
    ? undefined
    : `${Results.NOT_CHECKABLE}: claim(s) not requested: no part of ${lane} answers the collector(s) ${cell.notRequested.join(", ")}`

/**
 * Why the batch of `cells` on `lane` is refused before any call, or
 * `undefined`: a cell claims of a collector `rig` defines as `required`, and
 * nothing on the lane answers it. Names each such collector with the cells
 * claiming it.
 */
export const requiredUnansweredOf = (rig: RigPath.RigPath, lane: string, cells: ReadonlyArray<Cell>): string | undefined => {
  const claimants = new Map<string, Array<string>>()
  for (const cell of cells) {
    for (const name of cell.notRequested ?? []) {
      const defined = rig.collectors.get(name)
      if (defined === undefined || !Collector.isRequired(defined.manifest)) continue
      claimants.set(name, [...(claimants.get(name) ?? []), cell.id])
    }
  }
  if (claimants.size === 0) return undefined
  const named = [...claimants].map(([name, ids]) => `${name} (claimed by ${ids.join(", ")})`)
  return `the required collector(s) ${named.join("; ")} answer nothing on ${lane}: the batch is refused before any call`
}

/**
 * Whether the rig reads no call records of `lane`, a standing lane: hosted,
 * its system one the base neither starts nor stops, and the `call-records`
 * collector `rig` defines, where it defines one, not wired on it. Such a
 * system's records are out of the rig's reach, so no cell's call records are
 * judged there, and none is refused for it.
 */
export const readsNoRecordsOf = (rig: RigPath.RigPath, lane: LaneView.View): boolean => {
  if (lane.kind !== "hosted" || lane.sip.lifecycle !== "standing") return false
  const defined = rig.collectors.get(Postcondition.CALL_RECORDS)
  return defined === undefined || !CollectorPlan.isWiredOn(defined, lane.loaded)
}

/** What a cell's `call-records` line says where the lane lacks a part the `call-records` collector needs. */
export const NO_RECORD_SOURCE = "not requested: the lane states no record source"

/** What a cell's `call-records` line says where the lane has every part the `call-records` collector needs and excludes it. */
export const RECORDS_EXCLUDED = "not requested: the lane states a record source and excludes the call-records collector"

/** What a cell's `call-records` line says where the rig path defines no `call-records` collector. */
export const NO_RECORDS_COLLECTOR = "not requested: the rig path defines no call-records collector"

/** Why the rig reads no call records of `lane`, where {@link readsNoRecordsOf} holds. */
const unreadRecordsMessageOf = (rig: RigPath.RigPath, lane: LaneView.View): string => {
  const defined = rig.collectors.get(Postcondition.CALL_RECORDS)
  if (defined === undefined) return NO_RECORDS_COLLECTOR
  return CollectorPlan.hasPartsFor(defined, lane.loaded) ? RECORDS_EXCLUDED : NO_RECORD_SOURCE
}

/**
 * The informative `call-records` line of every judged cell on `lane` where
 * the rig reads no call records of it ({@link readsNoRecordsOf}), saying
 * why, `undefined` elsewhere: not checkable, it decides nothing.
 */
export const recordsLineOf = (rig: RigPath.RigPath, lane: LaneView.View): Verification.Verification | undefined =>
  readsNoRecordsOf(rig, lane)
    ? {
      name: Postcondition.CALL_RECORDS,
      source: Verification.BASE_SOURCES.rig,
      answer: "not-checkable",
      informative: true,
      message: unreadRecordsMessageOf(rig, lane)
    }
    : undefined

/**
 * `result` with `line`, where it is stated and the cell was judged (a pass
 * or a failure) holding no line of its name.
 */
export const withRecordsLine = <C extends Cell>(result: CellResult<C>, line: Verification.Verification | undefined): CellResult<C> => {
  if (line === undefined || (result.status !== "pass" && result.status !== "failure")) return result
  const held = [...(result.answered ?? []), ...(result.collected ?? [])].some((own) => own.name === line.name)
  return held ? result : withCollected(result, [line])
}

/**
 * Why a batch on `lane` is refused before any call, or `undefined`: `lane` is
 * hosted and the `call-records` collector `rig` defines as `required` is not
 * wired on it (a part it needs is missing, or the lane excludes it), so no
 * cell's call records would be judged. A standing lane whose records the
 * rig reads none of is not refused ({@link readsNoRecordsOf}).
 */
export const callRecordsUnwiredOf = (rig: RigPath.RigPath, lane: LaneView.View): string | undefined => {
  const defined = rig.collectors.get(Postcondition.CALL_RECORDS)
  if (lane.kind !== "hosted" || defined === undefined || !Collector.isRequired(defined.manifest)) return undefined
  if (CollectorPlan.isWiredOn(defined, lane.loaded) || readsNoRecordsOf(rig, lane)) return undefined
  const needs = (defined.manifest.needs ?? []).join(", ")
  return `the required collector ${Postcondition.CALL_RECORDS} is not wired on ${lane.id} (it needs the part(s) ${needs}): ` +
    "every cell's call records are judged, so the batch is refused before any call"
}
