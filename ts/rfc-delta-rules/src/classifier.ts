/**
 * The ready classifier over the generic rows (ADR-0062 item 4): a deployment
 * that places no row of its own ships lane lists only. Its lists name generic
 * ids; a cell's probes are named by the rows in this package's order, under the
 * facts {@link rfcFactsOf} reads off the cell once, and classed by the lane's
 * list (`@sip/delta-rules` `lane-lists.ts`).
 */
import { documentReadingOf } from "@sip/delta-rules/document-reading"
import { classify, type LanePolicy, loadLanePolicy } from "@sip/delta-rules/lane-lists"
import type { Classifier } from "@sip/pipeline"
import { rfcFactsOf } from "./facts.js"
import { RFC_RULES } from "./sections.js"

/** Every generic row's id: the ids a lane list of the ready classifier may name. */
export const RFC_ROW_IDS: ReadonlySet<string> = new Set(RFC_RULES.map((rule) => rule.id))

const WHY = new Map(RFC_RULES.map((rule) => [rule.id, rule.why]))

/** A generic row's ruling, its `why`; `undefined` for an id no generic row has. */
export const whyOf = (id: string): string | undefined => WHY.get(id)

/**
 * The list `name` and its `extends` chain, nearest first, from `dir`, a list
 * `<beside>/<name>.deltas.json` standing in where `beside` holds one; a list
 * naming an id no generic row has refuses (`DeltaRules.LaneListCorrupt`).
 */
export const loadPolicy = (name: string, dir: string, beside?: string) =>
  loadLanePolicy(name, { dir, beside, known: RFC_ROW_IDS })

/**
 * The classifier of one cell whose lane's list is `policy`: the facts read
 * once off its case context, each probe named by the first generic row and
 * classed by `policy` (no list: every named probe `unlisted`).
 */
export const cellClassifierOf = (policy: LanePolicy | undefined) =>
(context: Classifier.CaseContext): Classifier.ProbeClassifier => {
  const facts = rfcFactsOf(documentReadingOf(context.document), context.run)
  return (probe) => classify(policy, RFC_RULES, probe, facts)
}

/** The `Classifier` seam's per-cell read for lanes whose lists are `policies`, by lane. */
export const classifierFor = (policies: ReadonlyMap<string, LanePolicy>): Classifier.ClassifierFor => (lane, context) =>
  cellClassifierOf(policies.get(lane))(context)
