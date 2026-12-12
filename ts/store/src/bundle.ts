/**
 * Reading a run bundle off disk into rows.
 *
 * The bundle is self-describing: `campaign.json` names the cells and whether
 * each passed, and every cell carries the `pivot.json` it actually ran, its
 * `verdict.json`, its `classification.json` and its `rfc.json` — a cell that
 * wrote no `pivot.json` records the document its run-spec asked for — and
 * lists the files it holds as attachments (`attachments.jsonl`, `attachments.ts`). So the same reader serves the
 * live recorder, the seed and the rebuild — the DB never learns
 * anything the bundle did not already prove.
 *
 * A missing part is an answer, not an error: a run that died before it wrote
 * its index is `error` with no cases, and stays visible as such. A cell that was
 * SKIPPED has no `verdict.json` either — the index's own `skipped` verdict is
 * what says so, and the case is recorded as neither passed nor failed.
 *
 * Each cell's main error is decided here from what the cell wrote
 * (`main-error.ts`), its confrontation records read off
 * `confrontation.ndjson` for a failing cell, and whether the body gate or the
 * header gate refused it off `rule-hits.json`; which of the audit's charges STAND is the caller's ruling
 * (`charges`), asked only where the audit holds a charge, and every gating
 * finding stands where the caller has none. A source fault the audit wrote is
 * read as it stands: it is never the SUT's, no ruling answers for it, and
 * it fails nothing — it is the case's `sourceFault`, passed or failed, and
 * stands beside a failing case's main error.
 */
import { Bundle, Confrontation as Records, MainError, StepOrder, type Verification } from "@sip/contracts"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as path from "node:path"
import * as Attachments from "./attachments.js"
import { answeredOf, linesOf, VERIFICATIONS_FILE } from "./cell-lines.js"
import type { CaseResult, RunStatus } from "./model.js"

const { BAD_BODY, BAD_HEADER, failingBody, mainErrorOf, sourceFaultOf } = MainError
const { stepOrderOf } = StepOrder
type Confrontation = MainError.Confrontation

export interface BundleReading {
  readonly status: RunStatus
  readonly lane: string | undefined
  readonly mode: string | undefined
  readonly detail: string | undefined
  readonly cases: ReadonlyArray<CaseResult>
}

/**
 * The reader's one open question: of an audit's findings — the whole audit,
 * peer findings included, since they are the evidence a ruling reads — which
 * gating ones does the SUT answer for. Called with the cell directory, so a
 * ruling can read the cell's recording.
 */
export type Charges = (
  cellDir: string,
  findings: ReadonlyArray<Bundle.RfcFinding>
) => Effect.Effect<ReadonlyArray<Bundle.RfcFinding>, never, FileSystem.FileSystem>

export interface Options {
  readonly charges?: Charges
  /** The checks the bundle's lane does not make, each with its reason: its cells' lines say so (`cell-lines.ts`). */
  readonly notChecked?: Verification.NotChecked
}

/** Every gating finding stands. */
export const everyCharge: Charges = (_cellDir, findings) =>
  Effect.succeed(findings.filter((finding) => finding.gating))

interface Rollup {
  readonly cells?: ReadonlyArray<{
    readonly cell?: { readonly case?: string; readonly infra?: string }
    readonly passed?: boolean
    readonly dir?: string
    readonly skipped?: string
    readonly error?: string
    readonly restated?: string
    readonly restatedLines?: ReadonlyArray<unknown>
  }>
}

/** The file's text; empty where it is absent or unreadable. */
const textOf = (file: string): Effect.Effect<string, never, FileSystem.FileSystem> =>
  Effect.flatMap(FileSystem.FileSystem, (fs) => fs.readFileString(file)).pipe(Effect.orElseSucceed(() => ""))

/** The file as JSON; null where it is absent, unreadable or no JSON. */
const readJson = (file: string): Effect.Effect<unknown, never, FileSystem.FileSystem> =>
  Effect.flatMap(textOf(file), (text) =>
    text === "" ? Effect.succeed(null) : Effect.try(() => JSON.parse(text) as unknown).pipe(
      Effect.orElseSucceed(() => null)
    ))

const asRecord = (value: unknown): Record<string, unknown> | null =>
  typeof value === "object" && value !== null ? value as Record<string, unknown> : null

/**
 * The document a cell was asked to replay where it wrote no `pivot.json`: the
 * one its run-spec (`specs/<cell>.run-spec.json`) names — a v3 file, or a case
 * directory holding `scenario.json`; null where the spec names nothing that reads.
 */
const askedDocument = Effect.fn("Bundle.askedDocument")(function*(runDir: string, cellDir: string) {
  const spec = asRecord(yield* readJson(path.join(runDir, "specs", `${cellDir}.run-spec.json`)))
  const target = typeof spec?.["case"] === "string" ? spec["case"] as string : undefined
  if (target === undefined) return null
  const fs = yield* FileSystem.FileSystem
  const isDir = yield* fs.stat(target).pipe(
    Effect.map((info) => info.type === "Directory"),
    Effect.orElseSucceed(() => false)
  )
  return yield* readJson(isDir ? path.join(target, "scenario.json") : target)
})

/**
 * How many findings of `rfc.json` fail the cell: the SUT's gating ones; null
 * where the cell wrote none or was not audited.
 */
const rfcGatingOf = (rfc: Record<string, unknown> | null): number | null => {
  if (rfc === null || rfc["status"] !== "audited" || !Array.isArray(rfc["findings"])) return null
  return (rfc["findings"] as ReadonlyArray<unknown>).filter((f) => asRecord(f)?.["gating"] === true).length
}

/**
 * The verdict under the strict contract, else the file's own `status`,
 * `failed_step` and `failures` read as they stand: a verdict variant the
 * contract does not know yet still names where the run died.
 */
const verdictOf = (raw: Record<string, unknown> | null): Bundle.RunVerdict | null => {
  if (raw === null) return null
  try {
    return Bundle.decodeRunVerdictSync(raw)
  } catch {
    const failures = Array.isArray(raw["failures"])
      ? (raw["failures"] as ReadonlyArray<unknown>).filter((f) => typeof asRecord(f)?.["failure"] === "string")
      : []
    return {
      case: typeof raw["case"] === "string" ? raw["case"] : "",
      lane: typeof raw["lane"] === "string" ? raw["lane"] : "",
      status: raw["status"] === "ok" || raw["status"] === "ok-negative" ? raw["status"] : "failed",
      failures: failures as ReadonlyArray<Bundle.Failure>,
      ...(typeof raw["failed_step"] === "string" ? { failed_step: raw["failed_step"] } : {})
    }
  }
}

/**
 * The audit as the current contract spells it: a bundle already on disk may
 * name a source fault `harness_fault`, and reads as `source_fault`. Read-only:
 * nothing writes the old spelling.
 */
const respelled = (rfc: Record<string, unknown>): Record<string, unknown> => ({
  ...rfc,
  findings: (rfc["findings"] as ReadonlyArray<unknown>).map((entry) => {
    const finding = asRecord(entry)
    if (finding === null || !("harness_fault" in finding)) return entry
    const { harness_fault: old, ...rest } = finding
    return old === true ? { ...rest, source_fault: true } : rest
  })
})

/** The audit's findings, under the strict contract else read as they stand; none where the cell was not audited. */
const findingsOf = (stored: Record<string, unknown> | null): ReadonlyArray<Bundle.RfcFinding> => {
  if (stored === null || stored["status"] !== "audited" || !Array.isArray(stored["findings"])) return []
  const rfc = respelled(stored)
  try {
    const audit = Bundle.decodeRunRfcAuditSync(rfc)
    return audit.status === "audited" ? audit.findings : []
  } catch {
    return (rfc["findings"] as ReadonlyArray<unknown>).flatMap((entry) => {
      const finding = asRecord(entry)
      if (finding === null || typeof finding["rule"] !== "string" || typeof finding["detail"] !== "string") return []
      return [{
        rule: finding["rule"],
        lane: typeof finding["lane"] === "string" ? finding["lane"] : "",
        detail: finding["detail"],
        advisory: finding["advisory"] === true,
        gating: finding["gating"] === true,
        ...(typeof finding["offending"] === "number" ? { offending: finding["offending"] } : {}),
        ...(typeof finding["charged"] === "string" ? { charged: finding["charged"] } : {}),
        ...(typeof finding["actor"] === "string" ? { actor: finding["actor"] } : {}),
        ...(typeof finding["cancelled_by"] === "string" ? { cancelled_by: finding["cancelled_by"] } : {}),
        ...(typeof finding["caused_by"] === "string" ? { caused_by: finding["caused_by"] } : {}),
        ...(finding["source_fault"] === true ? { source_fault: true } : {}),
        ...(typeof finding["unjudged"] === "string" ? { unjudged: finding["unjudged"] } : {})
      } satisfies Bundle.RfcFinding]
    })
  }
}

/** Whether `rfc.json` states an audit of the cell. */
const auditedOf = (rfc: Record<string, unknown> | null): boolean => rfc?.["status"] === "audited"

/** Why `rfc.json` states the cell not audited; null where it audited it or is absent. */
const unauditedOf = (rfc: Record<string, unknown> | null): string | null =>
  rfc?.["status"] === "not-audited" ? String(rfc["reason"] ?? "no reason stated") : null

/** The confrontation counts `classification.json` states; none where the cell wrote no counts. */
const confrontationOf = (classification: Record<string, unknown> | null): Confrontation | undefined => {
  const unknown = classification?.["unknown"]
  const unlisted = classification?.["unlisted"]
  return typeof unknown === "number" && typeof unlisted === "number" ? { unknown, unlisted } : undefined
}

/** The file's lines as text; none where it is absent or unreadable. */
const linesOfFile = (file: string): Effect.Effect<ReadonlyArray<string>, never, FileSystem.FileSystem> =>
  Effect.map(textOf(file), (text) => text.split("\n").filter((line) => line.trim() !== ""))

/** One confrontation line as a record; undefined where it does not decode. */
const recordOf = (line: string): Records.ConfrontationRecord | undefined => {
  try {
    return Records.decodeConfrontationRecordSync(JSON.parse(line) as unknown)
  } catch {
    return undefined
  }
}

/**
 * The cell's confrontation records, earliest document step first; a line that
 * does not decode is skipped, and a cell with no readable
 * `confrontation.ndjson` has none.
 */
const recordsOf = (dir: string, document: unknown) =>
  Effect.map(linesOfFile(path.join(dir, "confrontation.ndjson")), (lines) =>
    Records.inStepOrder(lines.flatMap((line) => recordOf(line) ?? []), stepOrderOf(document)))

/** Which of the bless gates, the body's and the header's, the cell's `rule-hits.json` counts as what refused it. */
const gatesOf = (dir: string) =>
  Effect.map(readJson(path.join(dir, "rule-hits.json")), (hits) => {
    const fired = (rule: string): boolean =>
      Array.isArray(hits) &&
      hits.some((hit) => {
        const one = asRecord(hit)
        return one?.["family"] === "bless" && one["rule"] === rule && one["bucket"] === "fired"
      })
    return { body: fired(BAD_BODY), header: fired(BAD_HEADER) }
  })

/** Reads `<runDir>` into the rows one run occupies. */
export const read = Effect.fn("Bundle.read")(function*(runDir: string, options?: Options) {
  const charges = options?.charges ?? everyCharge
  const rollup = asRecord(yield* readJson(path.join(runDir, "campaign.json"))) as Rollup | null
  if (rollup === null) {
    return {
      status: "error",
      lane: undefined,
      mode: undefined,
      detail: "no campaign.json — the driver wrote no rollup",
      cases: []
    } satisfies BundleReading as BundleReading
  }
  const cells = rollup.cells ?? []
  const cases: Array<CaseResult> = []
  let lane: string | undefined
  let mode: string | undefined
  for (const cell of cells) {
    const dir = cell.dir === undefined ? undefined : path.join(runDir, cell.dir)
    const verdict = dir === undefined ? null : asRecord(yield* readJson(path.join(dir, "verdict.json")))
    const classification = dir === undefined ? null : asRecord(yield* readJson(path.join(dir, "classification.json")))
    const rfc = dir === undefined ? null : asRecord(yield* readJson(path.join(dir, "rfc.json")))
    const document = dir === undefined
      ? null
      : (yield* readJson(path.join(dir, "pivot.json"))) ?? (yield* askedDocument(runDir, cell.dir!))
    const caseId = cell.cell?.case ??
      (typeof verdict?.["case"] === "string" ? verdict["case"] as string : undefined)
    if (caseId === undefined) continue
    lane ??= cell.cell?.infra ??
      (typeof verdict?.["lane"] === "string" ? verdict["lane"] as string : undefined)
    mode ??= typeof classification?.["mode"] === "string" ? classification["mode"] as string : undefined
    const passed = cell.passed === true
    const skipped = typeof cell.skipped === "string" ? cell.skipped : null
    const findings = findingsOf(rfc)
    // The ruling costs a recording read, so it is asked only of a failing,
    // audited cell that holds a charge to rule on.
    const charged = passed || skipped !== null || dir === undefined || !findings.some((f) => f.gating)
      ? []
      : yield* charges(dir, findings)
    // Only a failing cell's records are read: the body gate fails every cell
    // carrying a body row no rule accepts, and nothing else reads them.
    const records = passed || skipped !== null || dir === undefined ? [] : yield* recordsOf(dir, document)
    const body = failingBody(records)
    const gates = dir === undefined || records.length === 0 ? { body: false, header: false } : yield* gatesOf(dir)
    const source = findings.filter((finding) => finding.source_fault === true)
    const sourceFault = sourceFaultOf(source)
    const decoded = verdictOf(verdict)
    const error = typeof cell.error === "string" ? cell.error : undefined
    const ran = dir !== undefined && skipped === null && error === undefined
    const restated = typeof cell.restated === "string"
      ? {
        reason: cell.restated,
        lines: (cell.restatedLines ?? []).filter((name): name is string => typeof name === "string")
      }
      : null
    cases.push({
      caseId,
      passed,
      verdict: typeof verdict?.["status"] === "string" ? verdict["status"] as string : "absent",
      skipped,
      failedStep: typeof verdict?.["failed_step"] === "string" ? verdict["failed_step"] as string : null,
      rfcGating: rfcGatingOf(rfc),
      bodyFailing: body.length,
      mainError: mainErrorOf({
        passed,
        skipped,
        ...(error === undefined ? {} : { error }),
        verdict: decoded,
        charged,
        source,
        confrontation: confrontationOf(classification),
        records,
        body,
        bodyGated: body.length > 0 && gates.body,
        headerGated: gates.header && Records.failingHeaders(records).length > 0
      }),
      ...(sourceFault === undefined ? {} : { sourceFault }),
      classification,
      document,
      ...(dir === undefined ? {} : { attachments: yield* Attachments.listed(dir) }),
      ...(ran
        ? {
          verifications: linesOf({
            passed,
            verdict: decoded,
            audit: auditedOf(rfc) ? findings : null,
            unaudited: unauditedOf(rfc),
            charged: restated === null ? charged : findings.filter((finding) => finding.gating),
            answered: answeredOf(yield* readJson(path.join(dir, VERIFICATIONS_FILE))),
            restated
          }, options?.notChecked)
        }
        : {})
    })
  }
  return {
    status: cases.length === 0 ? "no-cases" : "done",
    lane,
    mode,
    detail: cases.length === 0 ? "the rollup names no cell" : undefined,
    cases
  } satisfies BundleReading as BundleReading
})

