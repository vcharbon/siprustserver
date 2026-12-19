/**
 * The provisioned end-to-end campaigns as the summary pages read them: every
 * campaign this server knows ({@link listOf}), those the deployment defines read
 * anew at each request (the site pack's campaign facts), and one campaign's
 * reads (`campaign-landing.ts`, `campaign-runs.ts`): its landing, the runs a
 * failing check's streak is read over, a page of its run grid, one case ref's
 * runs. A case not ported is counted per lane, never listed. The pack names the
 * side vocabulary of a failed check, the label of what the decision said and
 * the family each case is listed under.
 *
 * The landing reads one run and the run it is compared to. The run read is
 * the one asked, whatever its age or scope, else the newest full run holding a
 * result, else the newest partial one, else the newest full one (still
 * running, or aborted with none); the run compared is the one asked, else
 * the newest earlier full run holding a result. Its picker lists the latest
 * full runs and the runs read. A replay of a cell of the run read is a partial
 * run newer than it and older than the next full run.
 *
 * The page may start runs of a campaign this deployment runs ({@link startsIn})
 * where it reads the server's own environment, which it is told: it is handed
 * every lane, its group and why this environment does not run it, if it does
 * not (`@sip/campaign-runner` `runnable.ts` over the pack's refusal), and the
 * lanes and tags the campaign states.
 *
 * One environment's runs are read at a time: the one asked, else this
 * server's own where it starts the campaign or wrote any, else the latest writer.
 *
 * A case reads as the newest run read that compiled it says: its title,
 * description, labels, the objects it uses and, in one case's read only, the
 * case file it was compiled from and every check each run declares of it.
 *
 * A cell that ran states its status (`Results.statusOf`) and its
 * verification lines; a lane counts the cells that did not run by status. A
 * cell replayed more than once on its lane lists every attempt, each by its
 * bundle directory, the kept one (the result) marked.
 *
 * A cell's files are its attachments (`attachments.ts`), read by the run and
 * case the lane stores it under; the view names the one a check's `said` was
 * read from. Where the cell holds no such log, the store's mark says why.
 *
 * One case's replays are read across every stored campaign's latest runs,
 * each with its bundle's media (`case-replays.ts`).
 */
import * as CampaignLanes from "@sip/campaign-runner/lanes"
import * as Runnable from "@sip/campaign-runner/runnable"
import { excludedOn } from "@sip/campaign-runner/selection"
import { Identity } from "@sip/corpus"
import type { LaneCatalog, LaneView } from "@sip/rig"
import { Sessions } from "@sip/store"
import type { CampaignTags } from "@sip/workspace"
import { Effect, Layer } from "effect"
import * as Context from "effect/Context"
import { FileSystem } from "effect/FileSystem"
import { Path } from "effect/Path"
import * as path from "node:path"
import type { CampaignCaseView, CampaignListed, CaseReplays } from "./api.ts"
import { CampaignLanding } from "./campaign-landing.ts"
import { CampaignRuns } from "./campaign-runs.ts"
import { replaysIn } from "./case-replays.ts"
import { casesOf, checkedOf, type Facts as ShapeFacts, headOf, laneOf, resultOf } from "./campaign-shape.ts"
import { ViewerConfig } from "./config.ts"
import { SitePack } from "./site-pack.ts"

/** The most runs a campaign read lists. */
export const MAX_RUNS = 60

/** How many runs a campaign read lists where it is asked no number. */
export const DEFAULT_RUNS = 30

/** One case ref's runs (`CampaignCaseView`). */
export type View = typeof CampaignCaseView.Type

export type Facts = ShapeFacts

/** What a campaign read is asked: how many runs, of which environment, which run among them. */
export interface Query {
  readonly limit?: number | undefined
  readonly env?: string | undefined
  readonly run?: number | undefined
}

/** What a landing is asked: a {@link Query}, and the run compared. */
export interface OverviewQuery extends Query {
  readonly vs?: number | undefined
}

/** What a grid page is asked: a {@link Query}, its runs those before `before`. */
export interface GridQuery extends Query {
  readonly before?: number | undefined
}

/** What one case's read is asked: a {@link Query} and the case ref. */
export interface CaseQuery extends Query {
  readonly ref: string
}

/** Every campaign this server knows: the `runnable` ones, whether or not they ever ran, and the `stored` ones whose bundles it reads, each once, sorted. */
export const listOf = (runnable: ReadonlyArray<string>, stored: ReadonlyArray<string>): ReadonlyArray<string> =>
  [...new Set([...runnable, ...stored])].sort()

/** The environment the server starts runs of `capture` in: its `own`, for a `runnable` campaign; null where it starts none. */
export const startsIn = (capture: string, own: string | null, runnable: ReadonlyArray<string>): string | null =>
  own !== null && runnable.includes(capture) ? own : null

/**
 * The campaigns a page may start: those `defined`; where the file does not read,
 * the one `asked`, so its start stays offered and the launch refuses naming the file.
 */
export const runnableOf = (defined: ReadonlyArray<{ readonly name: string }> | undefined, asked: string): ReadonlyArray<string> =>
  defined === undefined ? [asked] : defined.map((one) => one.name)

/** A campaign as the list of campaigns reads it. */
export type Listed = typeof CampaignListed.Type

export interface Interface {
  /** Every campaign this server knows ({@link listOf}). */
  readonly list: Effect.Effect<ReadonlyArray<string>>
  /** The same campaigns, each with its title. */
  readonly listed: Effect.Effect<ReadonlyArray<Listed>>
  readonly overview: (capture: string, query: OverviewQuery) => Effect.Effect<CampaignLanding.Overview>
  readonly streaks: (capture: string, query: Query) => Effect.Effect<CampaignLanding.Streaks>
  readonly grid: (capture: string, query: GridQuery) => Effect.Effect<CampaignLanding.Grid>
  readonly caseView: (capture: string, query: CaseQuery) => Effect.Effect<View>
  /** Every replay of the case `caseKey` in the latest runs of each stored campaign (`case-replays.ts`), newest first. */
  readonly replays: (caseKey: string) => Effect.Effect<typeof CaseReplays.Type>
}

export class Service extends Context.Service<Service, Interface>()("@sip/site/Campaign") {}

/**
 * One case ref's `runs` (newest first) as the pages read them, in the pack's
 * terms `facts`, its object links on the link `base` where stated; `total`
 * counts every run holding the ref.
 */
export const viewOf = (
  facts: Facts,
  capture: string,
  runs: ReadonlyArray<CampaignRuns.Run>,
  env: string | null = null,
  envs: ReadonlyArray<string> = [],
  launch: View["launch"] = null,
  own: string | null = null,
  base: string | undefined = undefined,
  title: string | null = null,
  total: number = runs.length
): View => ({
  capture,
  title,
  env,
  envs: [...envs],
  saidLabel: facts.saidLabel,
  saidLog: facts.saidLog,
  sides: [...facts.sides],
  lanes: [...new Set(runs.flatMap((run) => run.lanes.map((lane) => lane.lane)))].sort(),
  runs: runs.map((run) => ({ ...headOf(run), checked: checkedOf(run), lanes: run.lanes.map((lane) => laneOf(lane, resultOf)) })),
  cases: casesOf(facts, runs, runs, base),
  launch,
  own,
  total
})

/** The lanes of `catalog` a page start may name, under the pack's `refusal` here: each lane's group and its refusal. */
export const launchLanes = (
  refusal: Runnable.Refusal<LaneView.View>,
  catalog: LaneCatalog.Catalog
): NonNullable<View["launch"]>["lanes"] =>
  Runnable.standingsOf(refusal, catalog).map((one) => ({ lane: one.id, group: one.group, refused: one.refused }))

/** The tags `declared` names, each with what the page offers it as, the lanes of `catalog` excluding it, and whether the campaign's `allow` opts into it. */
export const launchTags = (
  declared: CampaignTags.Declared,
  catalog: LaneCatalog.Catalog,
  allow: ReadonlyArray<string> = []
): NonNullable<View["launch"]>["tags"] =>
  Object.entries(declared.tags).map(([tag, stated]) => ({
    tag,
    label: stated.label,
    warning: stated.warning ?? null,
    excludedOn: catalog.lanes.filter((lane) => excludedOn(declared, lane).includes(tag)).map((lane) => lane.id),
    allowed: allow.includes(tag)
  }))

/** Whether a header's lanes hold a result. */
const holdsResults = (header: CampaignRuns.Header): boolean => header.lanes.some((lane) => lane.results > 0)

/**
 * The run read among `full` (newest first): the one `asked` (any scope, from
 * `asked`'s own header), else the newest holding a result, else `partial`
 * (the newest partial run), else the newest full run; undefined where the
 * environment holds no run.
 */
export const runReadOf = (
  asked: CampaignRuns.Header | undefined,
  full: ReadonlyArray<CampaignRuns.Header>,
  partial: CampaignRuns.Header | undefined
): CampaignRuns.Header | undefined => asked ?? full.find(holdsResults) ?? partial ?? full[0]

/** The lane run ids of `header`. */
const laneRunIds = (header: CampaignRuns.Header): ReadonlyArray<number> => header.lanes.map((lane) => lane.runId)

/** `headers` with `more` added where absent, newest first. */
const withRuns = (headers: ReadonlyArray<CampaignRuns.Header>, more: ReadonlyArray<CampaignRuns.Header | undefined>) =>
  [...new Map([...headers, ...more.filter((h): h is CampaignRuns.Header => h !== undefined)].map((h) => [h.id, h])).values()]
    .sort((a, b) => b.id - a.id)

export const layer = Layer.effect(
  Service,
  Effect.gen(function*() {
    const results = yield* CampaignRuns.Service
    const pack = yield* SitePack.Service
    const facts = pack.campaigns
    const laneCatalog = pack.lanes
    const root = yield* Sessions.Service
    const fs = yield* FileSystem

    const definitions = Effect.suspend(() => facts.defined(process.env)).pipe(
      Effect.provideService(FileSystem, fs),
      Effect.orElseSucceed(() => undefined)
    )

    const own = (yield* Identity.Service).environment

    // The store is box-wide; a workspace's bundles live under its own root, out of this server's reach.
    const stored = results.captures.pipe(
      Effect.flatMap((captures) =>
        Effect.filter(captures, (capture) => fs.exists(path.join(root.dir, capture)).pipe(Effect.orElseSucceed(() => false)))
      ),
      Effect.orElseSucceed(() => [] as ReadonlyArray<string>)
    )

    const listed = Effect.gen(function*() {
      const defined = yield* definitions
      const names = listOf(runnableOf(defined, facts.defaultName), yield* stored)
      return names.map((capture) => ({ capture, title: defined?.find((one) => one.name === capture)?.title ?? null }))
    })

    const base = (yield* ViewerConfig.Service).linkBase

    /** The environment a read that names none reads: the one the campaign starts runs in, else this one, else the first of `envs`. */
    const envOf = (envs: ReadonlyArray<string>, starts: string | null): string | undefined =>
      starts ?? (own !== null && envs.includes(own) ? own : envs[0])

    /** The environment `query` reads of `capture`, every environment that wrote it, and where the server starts it. */
    const placeOf = (capture: string, query: Query) =>
      Effect.gen(function*() {
        const envs = yield* results.envs(capture)
        const defined = yield* definitions
        const starts = startsIn(capture, own, runnableOf(defined, capture))
        const env = query.env ?? envOf(envs, starts)
        const limit = Math.min(MAX_RUNS, Math.max(1, query.limit ?? DEFAULT_RUNS))
        return { envs, defined, starts, env, limit, ...(env === undefined ? {} : { scoped: { env } }) }
      })

    /** One header of `capture` by id; undefined where it is not one. */
    const headerOf = (capture: string, id: number | undefined) =>
      id === undefined
        ? Effect.succeed(undefined)
        : Effect.map(results.headers(capture, { ids: [id] }), (headers) => headers[0])

    /** The latest full runs `place` lists, the run read and the run compared. */
    const runsOf = (capture: string, place: Effect.Success<ReturnType<typeof placeOf>>, query: OverviewQuery) =>
      Effect.gen(function*() {
        const full = yield* results.headers(capture, { limit: place.limit, partial: false, ...place.scoped })
        const asked = yield* headerOf(capture, query.run)
        const partial = asked !== undefined || full.some(holdsResults)
          ? undefined
          : (yield* results.headers(capture, { limit: 1, partial: true, ...place.scoped }))[0]
        const read = runReadOf(asked, full, partial)
        const vs = read === undefined
          ? undefined
          : query.vs !== undefined
          ? yield* headerOf(capture, query.vs)
          : yield* comparedOf(capture, place, read)
        return { full, read, vs }
      })

    /**
     * The run `read` is compared to: the newest earlier full run that judged
     * a case `read` judged, else, where `read` judged none, the newest earlier
     * full run holding a result.
     */
    const comparedOf = (capture: string, place: Effect.Success<ReturnType<typeof placeOf>>, read: CampaignRuns.Header) =>
      Effect.gen(function*() {
        const earlier = (yield* results.headers(capture, { limit: place.limit, partial: false, before: read.id, ...place.scoped }))
          .filter(holdsResults)
        const judged = CampaignLanding.judgedOf(yield* results.outcomes(laneRunIds(read)))
        if (judged.length === 0) return earlier[0]
        for (const header of earlier) {
          if (CampaignLanding.judgedOf(yield* results.outcomes(laneRunIds(header), judged)).length > 0) return header
        }
        return undefined
      })

    const overview = (capture: string, query: OverviewQuery) =>
      Effect.gen(function*() {
        const place = yield* placeOf(capture, query)
        const { full, read, vs } = yield* runsOf(capture, place, query)
        const ids = [read, vs].filter((h): h is CampaignRuns.Header => h !== undefined).map((h) => h.id)
        const both = ids.length === 0 ? [] : yield* results.read(capture, { ids, lines: "thin", about: "described" })
        const run = both.find((r) => r.id === read?.id)
        const replays = read === undefined ? [] : yield* replaysOf(capture, place, read.id, run)
        const mine = place.defined?.find((one) => one.name === capture)
        const launch = place.starts !== null && (place.env === undefined || place.env === place.starts)
          ? {
            lanes: launchLanes(yield* facts.refusal(process.env).pipe(Effect.provideService(FileSystem, fs)), laneCatalog),
            // Declarations that do not read offer nothing: the launch itself refuses, naming the file.
            tags: launchTags(
              yield* facts.tags(process.env).pipe(
                Effect.provideService(FileSystem, fs),
                Effect.orElseSucceed((): CampaignTags.Declared => ({ file: "", tags: {}, tagCases: [] }))
              ),
              laneCatalog,
              mine?.allow
            ),
            defaultLanes: mine?.lanes?.map((lane) => CampaignLanes.resolve(facts.lanePrefix, laneCatalog, lane)) ?? null,
            collection: yield* facts.levels(process.env).pipe(Effect.provideService(FileSystem, fs))
          }
          : null
        return CampaignLanding.overviewOf(
          facts,
          { capture, title: mine?.title ?? null, env: place.env ?? null, envs: [...place.envs], launch, own: place.starts },
          withRuns(full, [read, vs]),
          { run, vs: both.find((r) => r.id === vs?.id) },
          replays,
          base
        )
      }).pipe(Effect.orDie)

    /** The replays of `run`'s cells: partial runs after run `id` and before the next full run holding a result. */
    const replaysOf = (
      capture: string,
      place: Effect.Success<ReturnType<typeof placeOf>>,
      id: number,
      run: CampaignRuns.Run | undefined
    ) =>
      Effect.gen(function*() {
        const next = (yield* results.headers(capture, { limit: place.limit, partial: false, after: id, oldest: true, ...place.scoped }))
          .find(holdsResults)
        const partials = yield* results.headers(capture, {
          limit: MAX_RUNS,
          partial: true,
          after: id,
          ...(next === undefined ? {} : { before: next.id }),
          ...place.scoped
        })
        const caseIds = [...new Set(run?.lanes.flatMap((lane) => lane.results.map((r) => r.caseId)) ?? [])]
        if (partials.length === 0 || caseIds.length === 0) return []
        const outcomes = yield* results.outcomes(partials.flatMap(laneRunIds), caseIds)
        return CampaignLanding.replaysOf(partials, outcomes)
      })

    const streaks = (capture: string, query: Query) =>
      Effect.gen(function*() {
        const place = yield* placeOf(capture, query)
        const { read } = yield* runsOf(capture, place, query)
        if (read === undefined) return CampaignLanding.streaksOf([])
        const earlier = yield* results.headers(capture, { limit: place.limit, partial: false, before: read.id, ...place.scoped })
        const failing = CampaignLanding.failingOf(yield* results.outcomes(laneRunIds(read)))
        const runs = earlier.length === 0 || failing.length === 0
          ? []
          : yield* results.read(capture, { ids: earlier.map((h) => h.id), lines: "thin", caseIds: failing, about: "none" })
        return CampaignLanding.streaksOf(runs)
      }).pipe(Effect.orDie)

    const grid = (capture: string, query: GridQuery) =>
      Effect.gen(function*() {
        const place = yield* placeOf(capture, query)
        const window = yield* results.headers(capture, {
          limit: place.limit,
          partial: false,
          ...(query.before === undefined ? {} : { before: query.before }),
          ...place.scoped
        })
        const asked = query.run === undefined || window.some((h) => h.id === query.run) ? undefined : yield* headerOf(capture, query.run)
        const page = withRuns(window, [asked])
        const oldest = window.at(-1)
        const older = oldest === undefined
          ? []
          : yield* results.headers(capture, { limit: 1, partial: false, before: oldest.id, ...place.scoped })
        const earlier = oldest !== undefined && older.length > 0 ? oldest.id : null
        const outcomes = yield* results.outcomes(page.flatMap(laneRunIds))
        const described = page.length === 0
          ? []
          : yield* results.read(capture, { ids: page.map((h) => h.id), results: false, about: "described" })
        return CampaignLanding.gridOf(facts, page, outcomes, described, earlier, base)
      }).pipe(Effect.orDie)

    const caseView = (capture: string, query: CaseQuery) =>
      Effect.gen(function*() {
        const place = yield* placeOf(capture, query)
        const held = yield* results.refRuns(capture, query.ref, {
          limit: place.limit,
          ...place.scoped,
          ...(query.run === undefined ? {} : { include: query.run })
        })
        const runs = held.ids.length === 0 ? [] : yield* results.read(capture, { ids: held.ids, ref: query.ref })
        const title = place.defined?.find((one) => one.name === capture)?.title ?? null
        return viewOf(facts, capture, runs, place.env ?? null, place.envs, null, place.starts, base, title, held.total)
      }).pipe(Effect.orDie)

    const paths = yield* Path
    const replays = (caseKey: string) =>
      Effect.gen(function*() {
        const found: Array<typeof CaseReplays.Type["replays"][number]> = []
        const defined = yield* definitions
        for (const capture of yield* stored) {
          const env = envOf(yield* results.envs(capture), startsIn(capture, own, runnableOf(defined, capture)))
          const asked = { limit: MAX_RUNS, ...(env === undefined ? {} : { env }) }
          const latest = [
            ...(yield* results.headers(capture, { ...asked, partial: false })),
            ...(yield* results.headers(capture, { ...asked, partial: true }))
          ]
          const ids = [...new Set(latest.map((header) => header.id))]
          const runs = ids.length === 0 ? [] : yield* results.read(capture, { ids, about: "none" })
          found.push(...(yield* replaysIn(capture, runs, path.join(root.dir, capture), caseKey)))
        }
        const newest = [...found].sort((a, b) => (a.startedAt < b.startedAt ? 1 : a.startedAt > b.startedAt ? -1 : 0))
        return { caseKey, replays: newest }
      }).pipe(Effect.provideService(FileSystem, fs), Effect.provideService(Path, paths), Effect.orDie)

    return Service.of({
      list: Effect.map(listed, (rows) => rows.map((row) => row.capture)),
      listed,
      overview,
      streaks,
      grid,
      caseView,
      replays
    })
  })
)

export * as Campaign from "./campaign.ts"
