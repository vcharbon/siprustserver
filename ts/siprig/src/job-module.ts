/**
 * The session module of the jobs (ADR-0092 items 7, 14 and 15): `fuzz`, `job`
 * and `campaign` (`job-surface.ts`) over a pack's lanes, its campaigns and its
 * launcher. A job is started as the site starts one, detached, and outlives
 * the session. The store is opened at the first use of a job, so that a
 * session with none still runs cases. A call placed again holds its lane under
 * the name of the session's runs, which then wait for it, and it for them.
 */
import { catalogLane, laneNamed } from "@sip/campaign-runner/lanes"
import { type Identity, JobStart, LaneHosting, Launcher, Locks, type Roots } from "@sip/corpus"
import { CaseSource, LaneCatalog, type LaneView } from "@sip/rig"
import type { Example, SessionHost, SessionModule } from "@sip/session"
import { StartedJob } from "@sip/session/session-module"
import type { CampaignRuns, Jobs as StoreJobs } from "@sip/store"
import type { Campaigns } from "@sip/workspace"
import * as Context from "effect/Context"
import * as Deferred from "effect/Deferred"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Layer from "effect/Layer"
import * as Random from "effect/Random"
import * as Result from "effect/Result"
import * as Scope from "effect/Scope"
import * as Semaphore from "effect/Semaphore"
import type * as ChildProcessSpawner from "effect/unstable/process/ChildProcessSpawner"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { FlowExample } from "./flow-example.ts"
import { FuzzGenerator } from "./fuzz-generator.ts"
import { type Fuzzed, FuzzLane } from "./fuzz-lane.ts"
import type { Reader } from "./fuzz-failures.ts"
import { JobRefused, JobUnread } from "./job-errors.ts"
import type { CampaignInfo, FuzzError, FuzzOptions, Jobs } from "./job-surface.ts"
import { JobView } from "./job-view.ts"
import { LaneHeld, LaneUnready } from "./run-errors.ts"

type Stored = StoreJobs.Service | CampaignRuns.Service | Launcher.Service | Identity.Service

type Services = FileSystem.FileSystem | ChildProcessSpawner.ChildProcessSpawner | Roots.Service

/** What a pack gives a session to start and read jobs with. */
export interface JobPack<L extends LaneView.View, R> {
  /** Its lanes as their files stand now, or why none reads. */
  readonly catalog: Effect.Effect<LaneCatalog.Catalog<L>, string, R>
  readonly deploymentOf: (catalog: LaneCatalog.Catalog<L>) => Effect.Effect<LaneHosting.Interface, never, R>
  /** What its lanes' ids start with and their short forms leave out. */
  readonly prefix: string
  /** Its campaigns as they stand now, or why they do not read. */
  readonly campaigns: Effect.Effect<ReadonlyArray<Campaigns.Base>, string, R>
  /** The name a run of case files alone is recorded under, or why the pack runs none. */
  readonly unnamed: Effect.Effect<string, string, R>
  /** The lanes, by id or short form, of a campaign that names none. */
  readonly lanesOf: (catalog: LaneCatalog.Catalog<L>) => Effect.Effect<ReadonlyArray<string>, never, R>
  /** The generator of the drawn calls on a lane that names no program of its own, and what reads them. */
  readonly binaries: FuzzGenerator.Binaries
  /** The session tree. */
  readonly sessions: string
  /** The store and the entry points of the jobs. */
  readonly store: Layer.Layer<Stored, unknown, R | Services>
  readonly services: Layer.Layer<R | Services>
}

const CALLS = 100
const CPS = 5

/** The seeds a job draws its own among. */
const SEEDS = 1_000_000_000

const BUILD = "Build callfuzz and callfuzz-load."

/** What to do where the program that draws the calls of `fuzzed` does not run. */
const repairOf = (fuzzed: Fuzzed): string =>
  fuzzed.placedBy === "program" ? `Correct that program, or generator in the table [fuzz] of ${fuzzed.lane.file ?? fuzzed.lane.id}, then start the job again.` : BUILD

const CORRECT = "Correct it, then start the job again."

const wrongOption = ({ calls, cps }: FuzzOptions): string | undefined => {
  if (calls !== undefined && !(Number.isInteger(calls) && calls > 0)) return "`calls` is a whole number above 0"
  if (cps !== undefined && !(cps > 0)) return "`cps` is a number above 0"
  return undefined
}

/** A placing of calls again: what stops it, and its end, the lane given back. */
interface Placing {
  readonly stop: Deferred.Deferred<never, LaneUnready>
  readonly ended: Deferred.Deferred<void>
}

/** The placings that go on, by lane. */
type Placings = Map<string, Set<Placing>>

const functionsOf = Effect.fn("JobModule.functionsOf")(function*<L extends LaneView.View, R>(pack: JobPack<L, R>, host: SessionHost) {
  const context = yield* Layer.build(pack.services)
  const scope = yield* Scope.Scope
  const opening = Semaphore.makeUnsafe(1)
  const placings: Placings = new Map()
  const by = `a run of session ${host.id}`
  let opened: Context.Context<Stored> | undefined

  /** States the lanes that calls are placed again on. */
  const tellHeld = Effect.suspend(() => host.holds([...placings].filter(([, placed]) => placed.size > 0).map(([lane]) => lane)))

  /** The store, opened once; a store that does not open is asked again at the next use. */
  const stored = opening.withPermits(1)(Effect.suspend(() =>
    opened !== undefined ? Effect.succeed(opened) : Effect.tap(Layer.buildWithScope(pack.store, scope), (built) => Effect.sync(() => void (opened = built)))
  )).pipe(
    host.aside,
    Effect.provideContext(context),
    Effect.map((built) => Context.merge(built, context)),
    Effect.mapError((error) => ({
      detail: `the store of the jobs does not open: ${error instanceof Error ? error.message : String(error)}`,
      next: "Start the store that DATABASE_URL names, or bring it up to date. `run` needs none."
    }))
  )

  const withStore = <A, E, N>(effect: Effect.Effect<A, E, N>) =>
    Effect.flatMap(Effect.mapError(stored, (why) => new JobRefused(why)), (built) => Effect.provideContext(effect, built))

  const refuse = (detail: string, next = CORRECT) => new JobRefused({ detail, next })

  const catalogued = Effect.mapError(pack.catalog, (why) => refuse(why))

  /** The lane that `name` names in `catalog`, by its id or its short form. */
  const laneIn = (catalog: LaneCatalog.Catalog<L>, name: string) => {
    const found = catalogLane(pack.prefix, catalog, name)
    return found === undefined
      ? Effect.fail(refuse(LaneCatalog.unloadedRefusal(catalog, name) ?? `there is no lane ${name}`, `The lanes are ${LaneCatalog.ids(catalog).join(", ")}.`))
      : Effect.succeed(found)
  }

  const fuzzedIn = (catalog: LaneCatalog.Catalog<L>, name: string) =>
    Effect.flatMap(laneIn(catalog, name), (lane) => Effect.fromResult(Result.mapError(FuzzLane.fuzzedOf(lane), (why) => new JobRefused(why))))

  const started = (kind: "campaign" | "fuzz") => <N>(launch: Effect.Effect<JobStart.Started, { readonly message: string }, N>) =>
    Effect.map(withStore(Effect.mapError(launch, ({ message }) => refuse(message, "Correct what it names, then start the job again."))), ({ id }) =>
      new StartedJob(id, kind, JobView.pageOf(id)))

  host.stops((target, other) =>
    Effect.gen(function*() {
      const lane = /^lane:(.+)$/.exec(target)?.[1]
      const placed = lane === undefined || other !== undefined ? undefined : placings.get(lane)
      if (placed === undefined || placed.size === 0) return undefined
      const stopped = new LaneUnready({ lane: lane!, detail: "the calls placed again on it were stopped", next: "Place them again." })
      yield* Effect.forEach([...placed], ({ ended, stop }) => Effect.andThen(Deferred.fail(stop, stopped), Deferred.await(ended)), { concurrency: "unbounded" })
      return `the calls placed again on ${lane} are stopped`
    })
  )

  /** `callfuzz-out args` with the lane `name` held and its system up. */
  const placedOn = (name: string) => (args: ReadonlyArray<string>): Effect.Effect<FuzzGenerator.Ended, FuzzError> =>
    Effect.gen(function*() {
      const caller = yield* Effect.context()
      const tell = (line: string) => Effect.provideContext(host.progress(line), caller)
      const asUnready = (error: { readonly message: string }) => new LaneUnready({ lane: name, detail: error.message, next: "Correct what it says, then place the call again." })
      const catalog = yield* Effect.mapError(pack.catalog, (message) => asUnready({ message }))
      const { lane } = yield* Effect.mapError(fuzzedIn(catalog, name), asUnready)
      const under = path.join(host.directory, "lanes", `${lane.id}-fuzz`)
      const waits = (whom: string | undefined) => whom === undefined ? Effect.void : tell(`waits for ${whom}`)
      const held = (waitMs: number) => FuzzLane.held(lane, by, under, { waitMs }, waits)
      const own = held(0).pipe(
        Effect.catchTag("Session.Held", (error) => error.held.includes(by) ? held(Locks.DEFAULT_WAIT_MS) : Effect.fail(error)),
        Effect.mapError((error) =>
          "_tag" in error && error._tag === "Session.Held"
            ? new LaneHeld({ lane: lane.id, by: error.held, next: "Wait for its end or stop it, then place the call again." })
            : asUnready(error)
        )
      )
      const placing: Placing = { stop: yield* Deferred.make<never, LaneUnready>(), ended: yield* Deferred.make<void>() }
      const placed = placings.get(lane.id) ?? new Set()
      const hosting = Layer.effect(LaneHosting.Service, Effect.map(pack.deploymentOf(catalog), (one) => LaneHosting.Service.of(one)))
      yield* Effect.acquireRelease(
        Effect.andThen(Effect.sync(() => placings.set(lane.id, placed.add(placing))), tellHeld),
        () => Effect.sync(() => placed.delete(placing)).pipe(Effect.andThen(tellHeld), Effect.andThen(Deferred.succeed(placing.ended, undefined)))
      )
      return yield* Effect.andThen(own, FuzzGenerator.ran(pack.binaries.reader, args, {}, (line) => void Effect.runFork(tell(line)))).pipe(
        Effect.scoped,
        Effect.provide(hosting),
        Effect.mapError((error) => error._tag === "GeneratorFailed" ? asUnready(error) : error),
        Effect.raceFirst(Deferred.await(placing.stop))
      )
    }).pipe(Effect.scoped, Effect.provideContext(context))

  const readerOn = (lane: string): Reader => ({
    read: (args) => Effect.mapError(FuzzGenerator.ran(pack.binaries.reader, args), ({ message }) => new JobUnread({ detail: message, next: BUILD })),
    placed: placedOn(lane)
  })

  const defined = Effect.mapError(pack.campaigns, (why) => refuse(why)).pipe(Effect.provideContext(context))

  /** What a campaign start asks: a campaign by its name, or case files. */
  const asked = (nameOrFiles: string | ReadonlyArray<string>) =>
    Effect.gen(function*() {
      if (typeof nameOrFiles !== "string") {
        if (nameOrFiles.length === 0) return yield* refuse("there is no case file to run", "Give one or more.")
        const capture = yield* Effect.mapError(pack.unnamed, (why) => refuse(why, "`campaign.list()` has the campaigns to start by their name."))
        return { capture, lanes: undefined, sources: yield* Effect.forEach(nameOrFiles, fileOf) }
      }
      const campaigns = yield* defined
      const named = campaigns.find(({ name }) => name === nameOrFiles)
      if (named !== undefined) return { capture: named.name, lanes: named.lanes ?? undefined }
      const there = campaigns.length === 0 ? "No campaign is declared" : `The campaigns are ${campaigns.map(({ name }) => name).join(", ")}`
      return yield* refuse(`there is no campaign ${nameOrFiles}`, `${there}. Give case files as a list: \`campaign.start(["cases.ts"])\`.`)
    })

  /** The case file `file` of the workspace, absolute; one whose cells, checks or types do not hold is refused before a job starts. */
  const fileOf = (file: string) =>
    Effect.gen(function*() {
      const absolute = path.resolve(host.workspace, file)
      const there = yield* (yield* FileSystem.FileSystem).stat(absolute).pipe(Effect.orElseSucceed(() => undefined))
      if (there === undefined) return yield* refuse(`there is no file ${file} in the workspace`)
      if (there.type !== "File" || path.relative(host.workspace, absolute).startsWith("..")) return absolute
      const exported = yield* Effect.mapError(host.load(file), (why) => refuse(`${file} does not load: ${why}`))
      return yield* Effect.fromResult(Result.mapBoth(CaseSource.cellsOf(file, exported), { onFailure: ({ message }) => refuse(message), onSuccess: () => absolute }))
    })

  const functions: Jobs = {
    fuzz: (options) =>
      Effect.gen(function*() {
        const wrong = wrongOption(options)
        if (wrong !== undefined) return yield* refuse(wrong)
        const fuzzed = yield* fuzzedIn(yield* catalogued, options.lane)
        const { lane } = fuzzed
        const { generator } = yield* Effect.mapError(FuzzGenerator.programsOf(fuzzed, pack.binaries, process.env["PATH"] ?? ""), ({ detail, next }) => refuse(detail, next))
        const undrawn = yield* Effect.mapError(FuzzGenerator.refusalOf(generator, fuzzed, options.cells ?? ""), ({ message }) => refuse(message, repairOf(fuzzed)))
        if (undrawn !== undefined) return yield* refuse(`no call is drawn from these \`cells\`: ${undrawn}`)
        const seed = options.seed ?? (yield* Random.nextIntBetween(1, SEEDS))
        return yield* started("fuzz")(JobStart.fuzz(pack.sessions, {
          lane: lane.id,
          cells: options.cells ?? "",
          calls: options.calls ?? CALLS,
          cps: Math.min(options.cps ?? CPS, lane.kind === "simulated" ? Infinity : lane.sip.ceilings?.starts_per_second ?? Infinity),
          seed: String(seed),
          audio: FuzzGenerator.isAudioChecked(fuzzed.fuzz, options.audio)
        }))
      }).pipe(Effect.provideContext(context)),
    job: (id) =>
      Effect.gen(function*() {
        const built = yield* Effect.mapError(stored, (why) => new JobUnread(why))
        const caller = yield* Effect.context()
        return yield* JobView.viewOf(id, {
          sessions: pack.sessions,
          readerOn,
          progress: (line) => Effect.provideContext(host.progress(line), caller),
          context: built
        })
      }),
    campaign: {
      start: (nameOrFiles, options) =>
        Effect.gen(function*() {
          const { capture, lanes, sources } = yield* asked(nameOrFiles)
          const catalog = yield* catalogued
          const named = options?.lanes ?? lanes ?? (yield* pack.lanesOf(catalog))
          if (named.length === 0) return yield* refuse("there is no lane to run on", "Name one in `lanes`.")
          yield* Effect.forEach(named, (name) => laneIn(catalog, name))
          return yield* started("campaign")(JobStart.campaign(pack.sessions, {
            capture,
            lanes: named.map((name) => laneNamed(pack.prefix, catalog, name)),
            case: null,
            subcase: null,
            rebuild: false,
            allow: [],
            collection: null,
            ...(sources === undefined ? {} : { sources })
          }))
        }).pipe(Effect.provideContext(context)),
      list: () =>
        Effect.map(defined, (campaigns) => campaigns.map(({ cases, lanes, name, title }): CampaignInfo => ({ name, title: title ?? name, cases, ...(lanes === null ? {} : { lanes }) })))
    }
  }
  return { ...functions }
})

/** What the examples of a pack's jobs name. */
export interface Named {
  /** A lane whose file says how drawn calls run on it; no example fuzzes where absent. */
  readonly fuzzed?: string
  /** What a campaign start names, and its lane. */
  readonly campaign: { readonly files: ReadonlyArray<string>; readonly lane: string } | { readonly name: string; readonly lane: string }
}

const fuzzExamplesOn = (lane: string): ReadonlyArray<Example> => [
  {
    topic: "fuzz",
    title: "Fuzz a lane, then find what its most frequent failure needs. The number is the one the first call answers",
    code: `
yield* fuzz({ lane: "${lane}", calls: 100 })

// the next call
const over = yield* (yield* job(12)).ended()
const [worst] = yield* over.failures()
if (worst !== undefined) print(worst, yield* worst.ladder(), yield* worst.minimise())

// To keep it, write the call as a case with bash, in fuzzed.ts for one, its checks what the system should have answered.
// Where minimise() names CallFlow, as examples("flow") does; where it names defineBasicCase:
//   import { defineBasicCase } from "@sip/basic-case"
//   export default [defineBasicCase({ title: "what fails", shape: "basic_call", caller: "sip:alice@atlanta.example.com",
//     callee: "sip:bob@biloxi.example.com", final: [{ field: "status", eq: 200 }], claims: { "call-records": { count: 1 } } })]
// It fails until the system is corrected. Then commit the file
yield* run(yield* load("fuzzed.ts"), { lane: "${lane}" })`
  },
  FlowExample.flowExampleOn(lane)
]

const campaignExample = (campaign: Named["campaign"]): Example => ({
  topic: "campaign",
  title: "files" in campaign ? "Run a file of cases as a campaign, and read its results" : "Run a campaign, and read its results",
  code: `
yield* campaign.start(${"files" in campaign ? `[${campaign.files.map((file) => JSON.stringify(file)).join(", ")}]` : JSON.stringify(campaign.name)}, { lanes: ["${campaign.lane}"] })

// the next call
const ran = yield* (yield* job(13)).ended()
yield* ran.result()`
})

const examplesOf = ({ campaign, fuzzed }: Named): ReadonlyArray<Example> => [
  ...(fuzzed === undefined ? [] : fuzzExamplesOn(fuzzed)),
  campaignExample(campaign)
]

/** The module over `pack`, its examples naming what `named` says. */
export const jobModuleOf = <L extends LaneView.View, R>(pack: JobPack<L, R>, named: Named): SessionModule => ({
  name: "jobs",
  summary: "drawn calls and campaigns as jobs, which outlive the session",
  surface: { file: fileURLToPath(new URL("./job-surface.ts", import.meta.url)), interface: "Jobs" },
  examples: examplesOf(named),
  make: (host) => functionsOf(pack, host)
})

export * as JobModule from "./job-module.ts"
