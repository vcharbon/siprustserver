/**
 * The CAMPAIGN RECORD (migration `19_campaign_runs`) over the results model
 * (`campaign-results.ts`): a campaign run is a `campaign_runs` row tying each
 * lane's store `runs` row; each cell that ran has a `campaign_cells` row
 * beside its case result (its bundle, its backend's log, its attempts).
 *
 * What the pack states of the run beside the base's columns is its TARGET, a
 * JSON object written at open and merged into later ({@link Interface.target});
 * what each case it compiled says of itself is a JSON value per case `ref`
 * ({@link Interface.describe}). The store keeps both as the pack wrote them and
 * hands them back unread: the pack that wrote them types them.
 */
import type { Verification } from "@sip/contracts"
import * as Context from "effect/Context"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import type { SqlError } from "effect/unstable/sql/SqlError"
import * as path from "node:path"
import {
  type Attempt,
  type CampaignRun,
  caseNameOf,
  checksOf,
  type Lane,
  type Log,
  type Outcome,
  outcomeOf,
  type Result,
  type RunSelection,
  statusOf
} from "./campaign-results.js"
import type { Provenance } from "./model.js"
import * as Sessions from "./sessions.js"
import * as Verifications from "./verifications.js"

/** What the pack states of the target a run drove: a JSON object, its keys the pack's. */
export type Target = Readonly<Record<string, unknown>>

/** What a campaign run row states when opened. */
export interface OpenRequest {
  readonly capture: string
  readonly env: string | null
  readonly branch: string | null
  readonly seed: string | null
  readonly dir: string
  readonly scope: string | null
  readonly selection: RunSelection
  readonly target: Target
}

/** A case result's cell as the store keeps it beside the result: its bundle directory, its log, its attempts. */
export interface CellRecord {
  readonly cell: string
  readonly log: Log | null
  /** Every attempt where the cell was replayed more than once; absent for one attempt. */
  readonly attempts?: ReadonlyArray<Attempt>
}

/** A campaign run as stored: the run, its target and what each case it compiled says of itself, by `ref`. */
export interface StoredRun extends CampaignRun {
  readonly target: Target
  readonly about: Readonly<Record<string, unknown>>
}

/** A case result's kept cell: its directory under the lane run's bundle, the case result it is (`runs.id`, its case id), and its run row's lane. */
export interface KeptCell {
  readonly cell: string
  readonly runId: number
  readonly caseId: string
  readonly lane: string
}

/** The characters of a result's error detail a thin read keeps. */
export const THIN_DETAIL = 4000

/**
 * How much of each run a read loads. Absent, everything: every line in full,
 * every result, every case's about whole.
 */
export interface ReadScope {
  /**
   * `thin`: every line's name, source, answer and marks, the detail of a
   * `fail` line only (what the result's status and failed checks read), and
   * each result's error detail cut to its first `THIN_DETAIL` characters;
   * `full`: every column.
   */
  readonly lines?: "full" | "thin"
  /** Only the results, and the abouts, of these case ids. */
  readonly caseIds?: ReadonlyArray<string>
  /** Only the results, and the about, of the case `ref`: the ref itself and each of its sub-cases. */
  readonly ref?: string
  /** `false`: no about; else each about without the top-level keys `omit` names. */
  readonly about?: false | { readonly omit: ReadonlyArray<string> }
  /** `false`: each lane with no result. */
  readonly results?: false
}

/** A read of a campaign's latest `limit` runs, or of the runs `ids` names. */
export type ReadOptions = (LatestOptions | { readonly ids: ReadonlyArray<number> }) & ReadScope

/** A read of run headers: the latest `limit` runs, or the runs `ids` names. */
export type HeaderOptions = LatestOptions | { readonly ids: ReadonlyArray<number> }

/** A lane of a run header: its store run row, and how many case results it holds. */
export interface LaneHeader extends Omit<Lane, "results"> {
  readonly results: number
}

/** A campaign run without its results: its row, its target and its lanes' rows. */
export interface RunHeader extends Omit<CampaignRun, "lanes"> {
  readonly target: Target
  readonly lanes: ReadonlyArray<LaneHeader>
}

/** What a case result of a lane run reads as: its status and outcome (`CampaignResults.statusOf`, `outcomeOf`). */
export interface CellOutcome {
  /** The lane's store run (`runs.id`). */
  readonly runId: number
  readonly caseId: string
  readonly skipped: string | null
  readonly status: Verification.CellStatus
  readonly outcome: Outcome
}

export interface LatestOptions {
  readonly limit: number
  readonly ids?: undefined
  readonly env?: string
  readonly include?: number
  /** Only the partial runs (`true`) or only the full ones (`false`); absent, both. */
  readonly partial?: boolean
  /** Only the runs before (older than) this one. */
  readonly before?: number
  /** Only the runs after (newer than) this one. */
  readonly after?: number
  /** The oldest `limit` runs of the selection instead of the latest; the answer stays newest first. */
  readonly oldest?: boolean
}

export interface Interface {
  readonly open: (request: OpenRequest) => Effect.Effect<number, SqlError>
  /** Ties a lane's store run row to the campaign run. */
  readonly link: (campaignRunId: number, runId: number) => Effect.Effect<void, SqlError>
  /** Merges `target`'s keys into the run's target, each replacing the one written before. */
  readonly target: (campaignRunId: number, target: Target) => Effect.Effect<void, SqlError>
  /** What each case the run compiled says about itself, by `ref`, replacing any written before. */
  readonly describe: (campaignRunId: number, about: Readonly<Record<string, unknown>>) => Effect.Effect<void, SqlError>
  /** A case result's cell, for a result its run row already holds, replacing any written before. */
  readonly writeCell: (runId: number, caseId: string, cell: CellRecord) => Effect.Effect<void, SqlError>
  readonly finish: (campaignRunId: number) => Effect.Effect<void, SqlError>
  /**
   * The campaign's latest `limit` runs, newest first (of environment `env`
   * where one is named, full or partial only where `partial` says), the run
   * `include` names among them whatever its age; or the runs `ids` names.
   */
  readonly read: (capture: string, options: ReadOptions) => Effect.Effect<ReadonlyArray<StoredRun>, SqlError>
  /** The campaign run that the job `id` opened, by its campaign and its number; null where it opened none. */
  readonly ofJob: (id: number) => Effect.Effect<{ readonly capture: string; readonly run: number } | null, SqlError>
  /** The runs `read` would answer for `options`, as headers: no result, no about. */
  readonly headers: (capture: string, options: HeaderOptions) => Effect.Effect<ReadonlyArray<RunHeader>, SqlError>
  /**
   * Every case result of the lane runs `runIds` (of the case ids `caseIds`
   * names, where it names them) as its status and outcome, read off the
   * answers of its deciding lines and whether a stated difference stands
   * beside them, without loading them.
   */
  readonly outcomes: (
    runIds: ReadonlyArray<number>,
    caseIds?: ReadonlyArray<string>
  ) => Effect.Effect<ReadonlyArray<CellOutcome>, SqlError>
  /**
   * The campaign runs of `capture` (of `env` where named) holding a result of
   * the case `ref` or one of its sub-cases, newest first: at most `limit`, the
   * run `include` among them whatever its age, and how many there are in all.
   */
  readonly refRuns: (
    capture: string,
    ref: string,
    options: { readonly limit: number; readonly env?: string; readonly include?: number }
  ) => Effect.Effect<{ readonly ids: ReadonlyArray<number>; readonly total: number }, SqlError>
  /** Every campaign the store holds a run of. */
  readonly captures: Effect.Effect<ReadonlyArray<string>, SqlError>
  /** The environments that wrote the campaign's runs, the latest writer first. */
  readonly envs: (capture: string) => Effect.Effect<ReadonlyArray<string>, SqlError>
  /**
   * Every case result of the lane run whose bundle is `bundlePath` (none
   * outside the session tree): its kept attempt's cell directory, by name.
   */
  readonly keptCells: (bundlePath: string) => Effect.Effect<ReadonlyArray<KeptCell>, SqlError>
}

export class Service extends Context.Service<Service, Interface>()("@sip/store/CampaignRuns") {}

interface RunRow {
  readonly id: string
  readonly capture: string
  readonly env: string | null
  readonly branch: string | null
  readonly seed: string | null
  readonly dir: string
  readonly scope: string | null
  readonly selection: RunSelection | null
  readonly target: Target
  readonly started_at: Date
  readonly finished_at: Date | null
}

interface AboutRow {
  readonly campaign_run_id: string
  readonly ref: string
  readonly about: unknown
}

interface LaneRow {
  readonly campaign_run_id: string
  readonly run_id: string
  readonly lane: string
  readonly status: string
  readonly detail: string | null
  readonly bundle_path: string
  readonly components: Provenance
}

interface ResultRow {
  readonly run_id: string
  readonly case_id: string
  readonly cell: string | null
  readonly log_records: number | null
  readonly log_missing: string | null
  readonly attempts: ReadonlyArray<Attempt> | null
  readonly passed: boolean
  readonly skipped: string | null
  readonly verdict: string
  readonly error_kind: string | null
  readonly error_rule: string | null
  readonly error_detail: string | null
}

type LineRow = Verifications.Row & { readonly run_id: string; readonly case_id: string }

interface OutcomeRow {
  readonly run_id: string
  readonly case_id: string
  readonly skipped: string | null
  readonly error_kind: string | null
  /** Each answer its deciding lines give, once; null where none decides it. */
  readonly answers: ReadonlyArray<Verification.Answer> | null
  /** Whether a line of the cell is a stated difference (a stated line is a failure, and decides nothing). */
  readonly stated: boolean
}

/** The log a cell row states: its records counted, or why it is missing; null where neither is stated. */
const logOf = (row: Pick<ResultRow, "log_records" | "log_missing">): Log | null =>
  row.log_records !== null
    ? { records: row.log_records }
    : row.log_missing !== null
    ? { missing: row.log_missing }
    : null

/** A case result row with its lines, as the model reads it. */
const resultOf = (row: ResultRow, lines: ReadonlyArray<Verification.Verification>): Result => ({
  caseId: row.case_id,
  cell: row.cell,
  log: logOf(row),
  passed: row.passed,
  skipped: row.skipped,
  verdict: row.verdict,
  errorKind: row.error_kind,
  errorRule: row.error_rule,
  errorDetail: row.error_detail,
  checks: checksOf(lines),
  verifications: lines,
  ...(row.attempts === null ? {} : { attempts: row.attempts })
})

export const layer = Layer.effect(
  Service,
  Effect.gen(function*() {
    const sql = yield* SqlClient
    const root = yield* Sessions.Service

    const open = Effect.fn("CampaignRuns.open")(function*(request: OpenRequest) {
      const rows = yield* sql<{ id: string }>`
        INSERT INTO campaign_runs (capture, env, branch, seed, dir, scope, selection, target)
        VALUES (${request.capture}, ${request.env}, ${request.branch}, ${request.seed}, ${request.dir},
                ${request.scope}, ${JSON.stringify(request.selection)}::jsonb, ${JSON.stringify(request.target)}::jsonb)
        RETURNING id
      `
      return Number(rows[0]!.id)
    })

    const link = Effect.fn("CampaignRuns.link")(function*(campaignRunId: number, runId: number) {
      yield* sql`
        INSERT INTO campaign_run_lanes (campaign_run_id, run_id) VALUES (${campaignRunId}, ${runId})
        ON CONFLICT DO NOTHING
      `
    })

    const target = Effect.fn("CampaignRuns.target")(function*(campaignRunId: number, stated: Target) {
      yield* sql`
        UPDATE campaign_runs SET target = target || ${JSON.stringify(stated)}::jsonb WHERE id = ${campaignRunId}
      `
    })

    const describe = Effect.fn("CampaignRuns.describe")(
      function*(campaignRunId: number, about: Readonly<Record<string, unknown>>) {
        yield* sql.withTransaction(Effect.gen(function*() {
          yield* sql`DELETE FROM campaign_case_about WHERE campaign_run_id = ${campaignRunId}`
          for (const [ref, one] of Object.entries(about)) {
            yield* sql`
              INSERT INTO campaign_case_about (campaign_run_id, ref, about)
              VALUES (${campaignRunId}, ${ref}, ${JSON.stringify(one)}::jsonb)
            `
          }
        }))
      }
    )

    const writeCell = Effect.fn("CampaignRuns.writeCell")(function*(runId: number, caseId: string, cell: CellRecord) {
      const log = cell.log
      yield* sql`
        INSERT INTO campaign_cells (run_id, case_id, cell, log_records, log_missing, attempts)
        VALUES (${runId}, ${caseId}, ${cell.cell},
                ${log !== null && "records" in log ? log.records : null},
                ${log !== null && "missing" in log ? log.missing : null},
                ${cell.attempts === undefined ? null : JSON.stringify(cell.attempts)}::jsonb)
        ON CONFLICT (run_id, case_id) DO UPDATE SET
          cell = EXCLUDED.cell, log_records = EXCLUDED.log_records, log_missing = EXCLUDED.log_missing,
          attempts = EXCLUDED.attempts
      `
    })

    const finish = Effect.fn("CampaignRuns.finish")(function*(campaignRunId: number) {
      yield* sql`UPDATE campaign_runs SET finished_at = now() WHERE id = ${campaignRunId}`
    })

    /** The rows of the campaign's latest `options.limit` runs, and of the one `options.include` names. */
    const latestRows = (capture: string, options: LatestOptions) => {
      const env = options.env === undefined ? sql`true` : sql`env = ${options.env}`
      const partial = options.partial === undefined
        ? sql`true`
        : options.partial
        ? sql`scope IS NOT NULL`
        : sql`scope IS NULL`
      const before = options.before === undefined ? sql`true` : sql`id < ${options.before}`
      const after = options.after === undefined ? sql`true` : sql`id > ${options.after}`
      const order = options.oldest === true ? sql`ASC` : sql`DESC`
      return sql<RunRow>`
        SELECT * FROM campaign_runs
        WHERE capture = ${capture} AND (
          id IN (
            SELECT id FROM campaign_runs WHERE capture = ${capture} AND ${env} AND ${partial} AND ${before} AND ${after}
            ORDER BY id ${order} LIMIT ${options.limit}
          )
          OR id = ${options.include ?? null}
        )
        ORDER BY id DESC
      `
    }

    /** The case results `scope` keeps, on a table aliased `x`. */
    const casesOf = (scope: ReadScope) =>
      scope.ref !== undefined
        ? sql`(x.case_id = ${scope.ref} OR left(x.case_id, ${scope.ref.length + 2}) = ${`${scope.ref} [`})`
        : scope.caseIds !== undefined
        ? sql`x.case_id = ANY(${scope.caseIds}::text[])`
        : sql`true`

    /** The abouts `scope` keeps. */
    const refsOf = (scope: ReadScope) =>
      scope.ref !== undefined
        ? sql`ref = ${scope.ref}`
        : scope.caseIds !== undefined
        ? sql`ref = ANY(${[...new Set(scope.caseIds.map((caseId) => caseNameOf(caseId).ref))]}::text[])`
        : sql`true`

    /** The lines of every cell of the lane runs `runIds` that `scope` keeps, by cell, in their order. */
    const linesOf = (runIds: ReadonlyArray<string>, scope: ReadScope) =>
      Effect.map(
        scope.lines === "thin"
          ? sql<LineRow>`
            SELECT run_id, case_id, batch_id, job_id, name, source, answer, NULL AS message,
                   CASE WHEN answer = 'fail' THEN detail END AS detail, informative, waived, stated
            FROM verifications x WHERE scope = 'cell' AND run_id = ANY(${runIds}::bigint[]) AND ${casesOf(scope)}
            ORDER BY run_id, case_id, ordinal
          `
          : sql<LineRow>`
            SELECT run_id, case_id, batch_id, job_id, name, source, answer, message, detail, informative, waived, stated
            FROM verifications x WHERE scope = 'cell' AND run_id = ANY(${runIds}::bigint[]) AND ${casesOf(scope)}
            ORDER BY run_id, case_id, ordinal
          `,
        (rows) => {
          const byCell = new Map<string, Array<Verification.Verification>>()
          for (const row of rows) {
            const key = Verifications.cellKey(Number(row.run_id), row.case_id)
            const list = byCell.get(key) ?? []
            list.push(Verifications.lineOf(row))
            byCell.set(key, list)
          }
          return byCell
        }
      )

    /** The run rows `options` names. */
    const runRows = (capture: string, options: HeaderOptions) =>
      options.ids === undefined
        ? latestRows(capture, options)
        : sql<RunRow>`
            SELECT * FROM campaign_runs WHERE capture = ${capture} AND id = ANY(${options.ids.map(String)}::bigint[])
            ORDER BY id DESC
          `

    /** The lane rows of the campaign runs `ids`, in lane run order. */
    const laneRows = (ids: ReadonlyArray<string>) =>
      sql<LaneRow>`
        SELECT l.campaign_run_id, r.id AS run_id, r.lane, r.status, r.detail, r.bundle_path, r.components
        FROM campaign_run_lanes l JOIN runs r ON r.id = l.run_id
        WHERE l.campaign_run_id = ANY(${ids}::bigint[])
        ORDER BY r.id
      `

    /** A run row as the model reads it, its lanes those `lanesOf` makes of its lane rows. */
    const runOf = <L>(run: RunRow, lanes: ReadonlyArray<LaneRow>, lanesOf: (lane: LaneRow) => L) => ({
      id: Number(run.id),
      capture: run.capture,
      env: run.env,
      branch: run.branch,
      seed: run.seed,
      dir: run.dir,
      scope: run.scope,
      selection: run.selection,
      target: run.target,
      startedAt: run.started_at.toISOString(),
      finishedAt: run.finished_at === null ? null : run.finished_at.toISOString(),
      lanes: lanes.filter((lane) => lane.campaign_run_id === run.id).map(lanesOf)
    })

    /** A lane row as the model reads it, with `results`. */
    const laneOf = <R>(lane: LaneRow, results: R) => ({
      runId: Number(lane.run_id),
      lane: lane.lane,
      status: lane.status,
      detail: lane.detail,
      bundlePath: Sessions.fromStored(root, lane.bundle_path),
      components: lane.components,
      results
    })

    const read = Effect.fn("CampaignRuns.read")(function*(capture: string, options: ReadOptions) {
      const runs = yield* runRows(capture, options)
      const ids = runs.map((run) => run.id)
      if (ids.length === 0) return []
      const about = options.about
      const abouts = about === false ? [] : yield* sql<AboutRow>`
        SELECT campaign_run_id, ref, ${about === undefined ? sql`about` : sql`about - ${about.omit}::text[]`} AS about
        FROM campaign_case_about WHERE campaign_run_id = ANY(${ids}::bigint[]) AND ${refsOf(options)}
      `
      const lanes = yield* laneRows(ids)
      const runIds = options.results === false ? [] : lanes.map((lane) => lane.run_id)
      const results = runIds.length === 0 ? [] : yield* sql<ResultRow>`
        SELECT x.run_id, x.case_id, c.cell, c.log_records, c.log_missing, c.attempts,
               x.passed, x.skipped, x.verdict, x.error_kind, x.error_rule,
               ${options.lines === "thin" ? sql`left(x.error_detail, ${THIN_DETAIL})` : sql`x.error_detail`} AS error_detail
        FROM case_results x
        LEFT JOIN campaign_cells c ON c.run_id = x.run_id AND c.case_id = x.case_id
        WHERE x.run_id = ANY(${runIds}::bigint[]) AND ${casesOf(options)}
        ORDER BY x.run_id, x.case_id
      `
      const lines = runIds.length === 0 ? new Map() : yield* linesOf(runIds, options)
      const resultsOf = new Map<string, Array<Result>>()
      for (const row of results) {
        const list = resultsOf.get(row.run_id) ?? []
        list.push(resultOf(row, lines.get(Verifications.cellKey(Number(row.run_id), row.case_id)) ?? []))
        resultsOf.set(row.run_id, list)
      }
      const aboutsOf = new Map<string, Array<AboutRow>>()
      for (const row of abouts) aboutsOf.set(row.campaign_run_id, [...(aboutsOf.get(row.campaign_run_id) ?? []), row])
      return runs.map((run): StoredRun => ({
        ...runOf(run, lanes, (lane): Lane => laneOf(lane, resultsOf.get(lane.run_id) ?? [])),
        about: Object.fromEntries((aboutsOf.get(run.id) ?? []).map((row) => [row.ref, row.about]))
      }))
    })

    const ofJob = Effect.fn("CampaignRuns.ofJob")(function*(id: number) {
      const [row] = yield* sql<{ capture: string; run: string }>`
        SELECT c.capture, c.id AS run
        FROM runs r JOIN campaign_run_lanes l ON l.run_id = r.id JOIN campaign_runs c ON c.id = l.campaign_run_id
        WHERE r.job_id = ${id}
        ORDER BY c.id DESC LIMIT 1
      `
      return row === undefined ? null : { capture: row.capture, run: Number(row.run) }
    })

    const headers = Effect.fn("CampaignRuns.headers")(function*(capture: string, options: HeaderOptions) {
      const runs = yield* runRows(capture, options)
      const ids = runs.map((run) => run.id)
      if (ids.length === 0) return []
      const lanes = yield* laneRows(ids)
      const counts = yield* sql<{ run_id: string; results: string }>`
        SELECT run_id, count(*) AS results FROM case_results
        WHERE run_id = ANY(${lanes.map((lane) => lane.run_id)}::bigint[]) GROUP BY run_id
      `
      const countOf = new Map(counts.map((row) => [row.run_id, Number(row.results)]))
      return runs.map((run): RunHeader => runOf(run, lanes, (lane): LaneHeader => laneOf(lane, countOf.get(lane.run_id) ?? 0)))
    })

    const outcomes = Effect.fn("CampaignRuns.outcomes")(function*(runIds: ReadonlyArray<number>, caseIds?: ReadonlyArray<string>) {
      if (runIds.length === 0) return []
      const ids = runIds.map(String)
      const scope = casesOf(caseIds === undefined ? {} : { caseIds })
      const rows = yield* sql<OutcomeRow>`
        SELECT x.run_id, x.case_id, x.skipped, x.error_kind, v.answers, coalesce(v.stated, false) AS stated
        FROM case_results x
        LEFT JOIN (
          SELECT run_id, case_id,
                 array_agg(DISTINCT answer) FILTER (
                   WHERE NOT informative AND NOT waived AND NOT stated AND answer <> 'not-checked'
                 ) AS answers,
                 bool_or(stated) AS stated
          FROM verifications x
          WHERE scope = 'cell' AND run_id = ANY(${ids}::bigint[]) AND ${scope}
          GROUP BY run_id, case_id
        ) v ON v.run_id = x.run_id AND v.case_id = x.case_id
        WHERE x.run_id = ANY(${ids}::bigint[]) AND ${scope}
        ORDER BY x.run_id, x.case_id
      `
      return rows.map((row): CellOutcome => {
        const deciding = (row.answers ?? []).map((answer): Verification.Verification => ({ name: "", source: "", answer }))
        const stated: ReadonlyArray<Verification.Verification> = row.stated
          ? [{ name: "", source: "", answer: "fail", stated: true }]
          : []
        const result = { skipped: row.skipped, errorKind: row.error_kind, verifications: [...deciding, ...stated] }
        return { runId: Number(row.run_id), caseId: row.case_id, skipped: row.skipped, status: statusOf(result), outcome: outcomeOf(result) }
      })
    })

    const refRuns = Effect.fn("CampaignRuns.refRuns")(function*(
      capture: string,
      ref: string,
      options: { readonly limit: number; readonly env?: string; readonly include?: number }
    ) {
      const env = options.env === undefined ? sql`true` : sql`c.env = ${options.env}`
      const rows = yield* sql<{ id: string }>`
        SELECT DISTINCT c.id FROM campaign_runs c
        JOIN campaign_run_lanes l ON l.campaign_run_id = c.id
        JOIN case_results x ON x.run_id = l.run_id
        WHERE c.capture = ${capture} AND ${env} AND ${casesOf({ ref })}
        ORDER BY c.id DESC
      `
      const all = rows.map((row) => Number(row.id))
      const kept = all.slice(0, options.limit)
      const include = options.include
      const ids = include !== undefined && all.includes(include) && !kept.includes(include) ? [...kept, include] : kept
      return { ids, total: all.length }
    })

    const captures = Effect.map(
      sql<{ capture: string }>`SELECT DISTINCT capture FROM campaign_runs ORDER BY capture`,
      (rows) => rows.map((row) => row.capture)
    )

    const envs = Effect.fn("CampaignRuns.envs")(function*(capture: string) {
      const rows = yield* sql<{ env: string }>`
        SELECT env FROM campaign_runs WHERE capture = ${capture} AND env IS NOT NULL
        GROUP BY env ORDER BY max(id) DESC
      `
      return rows.map((row) => row.env)
    })

    const keptCells = Effect.fn("CampaignRuns.keptCells")(function*(bundlePath: string) {
      const stored = path.relative(root.dir, path.resolve(bundlePath))
      if (stored === "" || stored.startsWith("..") || path.isAbsolute(stored)) return []
      const rows = yield* sql<{ cell: string; run_id: string; case_id: string; lane: string }>`
        SELECT c.cell, c.run_id, c.case_id, r.lane FROM campaign_cells c JOIN runs r ON r.id = c.run_id
        WHERE r.bundle_path = ${stored} ORDER BY c.cell
      `
      return rows.map((row): KeptCell => ({ cell: row.cell, runId: Number(row.run_id), caseId: row.case_id, lane: row.lane }))
    })

    return Service.of({
      open,
      link,
      target,
      describe,
      writeCell,
      finish,
      read,
      headers,
      ofJob,
      outcomes,
      refRuns,
      captures,
      envs,
      keptCells
    })
  })
)
