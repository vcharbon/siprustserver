/**
 * The base's CELL HOST on the corpus route (`@sip/corpus` `CellHost`): what a
 * replayed cut case runs under on a lane of the pack's catalog, built from
 * the campaign's own functions, so a cell is placed and judged on the corpus
 * route as the campaign places and judges a case on the same lane.
 *
 * - The interpreter is the one the sweep names (`Tools.ready("interpreter")`).
 * - Its lane block is the campaign's (`base-lane-hosting.ts` `laneBlockOf`):
 *   the b-leg dialled at the endpoint the document's first call lands on, the
 *   planes its streams call for (`@sip/rig` `CaseSource.cutPlanesOf`). A case
 *   the lane cannot place (`@sip/campaign-runner` `unplacedOf`), or its
 *   lane's preparer states not runnable (`base-preparations.ts`), is a skip
 *   naming why (`@sip/driver` `LaneNotRunnable`).
 * - Its run overlay is the campaign's compiled one: the lane's timer
 *   tolerance and its endpoint rebinding, each called endpoint at the lane's
 *   n-th fixed address where it fixes them; the partial overlay its lane's
 *   preparer wrote for it merged over that.
 * - Its probes are classified by the delta list the lane names
 *   (`base-deltas.ts`), every probe `unknown` on a lane naming none.
 * - A failed cell whose every verdict failure the lane states (its
 *   `[differences]` table, `@sip/campaign-runner` `statedOf`, or a rule its
 *   delta list accepts, `deltaStatedOf`), with no gating RFC charge, is
 *   restated as passed, naming each difference; any other failure stands.
 *
 * It runs no crate test, files no bless audit, and stands every gating
 * charge.
 */
import { NodeServices } from "@effect/platform-node"
import { calledOf, dialledCallersOf, egressOf } from "@sip/campaign-runner/cases"
import { classifiedOf, type Deltas, deltaStatedOf } from "@sip/campaign-runner/deltas"
import { endpointAddresses, timingToleranceOf, unplacedOf } from "@sip/campaign-runner/lanes"
import { mergedOf } from "@sip/campaign-runner/overlays"
import { statedOf } from "@sip/campaign-runner/stated"
import { Bundle, Campaign, type Pivot } from "@sip/contracts"
import { CellHost } from "@sip/corpus"
import { type LaneBlock, LanePresets, RoutingCompiler, type TestInvocation } from "@sip/driver"
import { Classifier, Reclassifier } from "@sip/pipeline"
import { CaseSource, LaneCatalog, type LaneView, Planes } from "@sip/rig"
import { Bundle as StoreBundle } from "@sip/store"
import { ReplayCli } from "@sip/toolchain"
import * as ConfigProvider from "effect/ConfigProvider"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Layer from "effect/Layer"
import * as path from "node:path"
import { laneBlockOf } from "./base-lane-hosting.ts"
import type { BasePreparations } from "./base-preparations.ts"

/** What the cell host reads of the pack: its lanes, the delta list each one names, and what their preparers stated of the batch's cells (none where absent). */
export interface Lanes {
  readonly catalog: LaneCatalog.Catalog
  readonly deltas: ReadonlyMap<string, Deltas>
  readonly preparations?: BasePreparations.Preparations
}

/** The lane `cell` names, or the driver's refusal naming the lanes there are. */
const laneOf = (lanes: Lanes, cell: Campaign.PivotReplayCell) => {
  const found = LaneCatalog.find(lanes.catalog, cell.lane)
  return found === undefined
    ? Effect.fail(new LanePresets.LaneUnknown({ lane: cell.lane, detail: `no such lane: the lanes are ${lanes.catalog.lanes.map((one) => one.id).join(", ")}` }))
    : Effect.succeed(found)
}

/** The lane block of `cell` of `pivot` on its lane, or why the lane does not run it. */
export const blockOf = (lanes: Lanes, cell: Campaign.PivotReplayCell, pivot: Pivot.PivotV3) =>
  Effect.gen(function*() {
    const found = yield* laneOf(lanes, cell)
    const prepared = lanes.preparations?.of(cell.case)?.unrunnable
    if (prepared !== undefined) return yield* new LanePresets.LaneNotRunnable({ lane: cell.lane, reason: prepared })
    const unplaced = unplacedOf(found, { ref: Campaign.cellCaseId(cell), endpoints: pivot.endpoints.map(({ id }) => id), called: calledOf(pivot), dialledCallers: dialledCallersOf(pivot) })
    if (unplaced !== undefined) return yield* new LanePresets.LaneNotRunnable({ lane: cell.lane, reason: unplaced })
    const egress = cell.egressEndpoint ?? egressOf(pivot)
    if (egress === undefined) {
      return yield* new LanePresets.LaneNotRunnable({ lane: cell.lane, reason: "no endpoint the case's b-legs land on" })
    }
    return laneBlockOf(found, { egress, planes: Planes.askedOf(CaseSource.cutPlanesOf(pivot)) }) as LaneBlock
  })

/** The run overlay of `pivot` on `found`: the lane's timer tolerance and its endpoint rebinding, `partial` merged over them where given (`@sip/campaign-runner` `mergedOf`). */
export const overlayOf = (found: LaneView.View, pivot: Pivot.PivotV3, partial?: Readonly<Record<string, unknown>>): Bundle.RunOverlay => {
  const addresses = endpointAddresses(found, { endpoints: pivot.endpoints.map((endpoint) => endpoint.id), called: calledOf(pivot) })
  const compiled = {
    timing_tolerance_ms: timingToleranceOf(found),
    ...(Object.keys(addresses).length === 0 ? {} : { endpoint_addresses: addresses })
  }
  return (partial === undefined ? compiled : mergedOf(compiled, partial)) as Bundle.RunOverlay
}

/** Whether the cell at `dir` holds a gating RFC charge; a cell with no audit holds none. */
const chargedAt = (dir: string) =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    const file = path.join(dir, "rfc.json")
    if (!(yield* fs.exists(file))) return false
    const audit = yield* Bundle.decodeRunRfcAudit(JSON.parse(yield* fs.readFileString(file)) as unknown)
    return Bundle.rfcGating(audit).length > 0
  })

/**
 * `outcome` as the lane judges it: passed as it stands; a failed one restated
 * as passed where its lane states every failure of its verdict and the RFC
 * audit charges it with nothing, naming the differences; else failed.
 */
export const reclassifiedOf = (lanes: Lanes, outcome: Reclassifier.RunOutcome) =>
  Effect.gen(function*() {
    if (outcome.passed) return { passed: true } satisfies Reclassifier.Reclassified
    const found = LaneCatalog.find(lanes.catalog, outcome.lane)
    const failures: ReadonlyArray<Readonly<Record<string, unknown>>> = outcome.verdict.failures ?? []
    if (found === undefined || failures.length === 0 || (yield* chargedAt(outcome.dir))) return { passed: false }
    const tabled = found.differences === undefined ? new Map() : statedOf(found.differences, failures)
    const deltas = lanes.deltas.get(outcome.lane)
    const classified = deltas === undefined ? undefined : yield* classifiedOf(deltas, outcome.dir)
    const byRule = deltas === undefined || classified === undefined ? new Map() : deltaStatedOf(deltas, failures, classified, new Set(tabled.keys()))
    const stated = new Map([...tabled, ...byRule])
    if (stated.size < failures.length) return { passed: false }
    const names = [...new Set([...stated.values()].map((one) => one.difference))]
    return { passed: true, reason: `restated: every failure is a difference the lane states: ${names.join(", ")}` }
  }).pipe(Effect.catchCause(() => Effect.succeed({ passed: false } satisfies Reclassifier.Reclassified)))

/** The cell services of one sweep over `lanes`, its cells exec'ing `interpreter`. */
export const servicesOf = (lanes: Lanes, interpreter: string) =>
  Layer.mergeAll(
    ReplayCli.layer.pipe(
      Layer.provide(ConfigProvider.layerAdd(ConfigProvider.fromUnknown({ REPLAY_BIN: interpreter }), { asPrimary: true })),
      Layer.orDie
    ),
    LanePresets.layerWith((cell, pivot) => blockOf(lanes, cell, pivot)),
    RoutingCompiler.layerWith((cell, pivot) =>
      Effect.mapBoth(laneOf(lanes, cell), {
        onFailure: (unknown) => new RoutingCompiler.RoutingRefused({ case: Campaign.cellCaseId(cell), lane: cell.lane, detail: unknown.detail }),
        onSuccess: (found) => overlayOf(found, pivot, lanes.preparations?.of(cell.case)?.overlay)
      })),
    Classifier.layerWith((lane, context) => lanes.deltas.get(lane)?.classifierFor(context) ?? (() => Classifier.UNKNOWN)),
    Layer.succeed(Reclassifier.Service, Reclassifier.Service.of({
      reclassify: (outcome) => reclassifiedOf(lanes, outcome).pipe(Effect.provide(NodeServices.layer))
    }))
  )

/** How a crate-test cell runs here: it fails; a cut's cases are replay cells, never crate tests. */
const NO_CRATE_TEST: TestInvocation = { command: "false", args: () => [] }

/** The base's cell host over `lanes`. */
export const layerOf = (lanes: Lanes) =>
  CellHost.layerWith({
    tests: Effect.succeed(NO_CRATE_TEST),
    services: (request) => servicesOf(lanes, request.interpreter),
    auditLines: () => Effect.succeed([]),
    charges: StoreBundle.everyCharge,
    hitsOf: () => []
  })

export * as BaseCellHost from "./base-cell-host.ts"
