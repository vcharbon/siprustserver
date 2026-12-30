/**
 * The session module that runs calls (ADR-0092 item 9): `lanes`, `load`, `run`
 * and `compare` (`run-surface.ts`) over a pack's lanes, its hosting and its
 * way of writing a cell. What it runs is recorded in no store.
 */
import { catalogLane, pacingOf } from "@sip/campaign-runner/lanes"
import type { Cell } from "@sip/campaign-runner/cell"
import { CaseSource, LaneCatalog, type LaneView } from "@sip/rig"
import type { Example, SessionHost, SessionModule } from "@sip/session"
import type { Declared } from "@sip/workspace/campaign-tags"
import * as Duration from "effect/Duration"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Layer from "effect/Layer"
import * as Result from "effect/Result"
import { createRequire } from "node:module"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { broken, RunCells, type SourceCompiler } from "./run-cells.ts"
import { compare } from "./run-compare.ts"
import { LaneUnknown } from "./run-errors.ts"
import { type LanePack, RunLanes, type Services } from "./run-lanes.ts"
import type { Case, LaneInfo, RunOptions, Runs } from "./run-surface.ts"

/** What a pack gives a session to run cases with. */
export interface RunPack<C extends Cell, L extends LaneView.View, R> extends LanePack<C, L, R> {
  /** Its lanes as their files stand now, or why none reads. */
  readonly catalog: Effect.Effect<LaneCatalog.Catalog<L>, string, R>
  readonly compiler: SourceCompiler<C, R>
  /** The campaign tags its workspace declares, or why they do not read. */
  readonly declared: Effect.Effect<Declared, string, R>
  /** The binary that checks a case's document. */
  readonly pivotSchema: Effect.Effect<string, Error, R>
  readonly services: Layer.Layer<R | Services>
}

const SELF = fileURLToPath(import.meta.url)

/** How long a lane that no run uses stands, where the session does not say. */
const IDLE = "4 hours"

/** The bound of a wait that the case does not state, in seconds. */
const WITHIN_S = 10

const CALL = `import { defineBasicCase } from "@sip/basic-case"
const call = defineBasicCase({
  title: "a call answered",
  shape: "basic_call",
  caller: "sip:alice@atlanta.example.com",
  callee: "sip:bob@biloxi.example.com",
  final: [{ field: "status", eq: 200 }]
})`

/** Two runs compared: of the lanes `lane` and `other`, or one after the other where there is no other. */
const compared = (lane: string, other: string | undefined): Example =>
  other === undefined
    ? {
      topic: "run",
      title: "Compare two runs of the same cases",
      code: `
const cases = yield* load("cases.ts")
const before = yield* run(cases, { lane: "${lane}" })
const after = yield* run(cases, { lane: "${lane}" })
compare(before, after)`
    }
    : {
      topic: "run",
      title: "Run the same cases on two lanes at the same time and compare",
      code: `
const cases = yield* load("cases.ts")
const [before, after] = yield* Effect.all([run(cases, { lane: "${lane}" }), run(cases, { lane: "${other}" })], { concurrency: 2 })
compare(before, after)`
    }

const examplesOn = (lane: string, other: string | undefined): ReadonlyArray<Example> => [
  {
    topic: "run",
    title: "Write a case, run it and read its call",
    code: `
${CALL}
const first = yield* run(call, { lane: "${lane}" })
print(first, first.results[0]?.ladder())

// the next call
const invite = first.results[0]?.messages.find((message) => message.method === "INVITE")
invite?.header("From")`
  },
  {
    topic: "run",
    title: "Run the cases of a file of the workspace, and look at one that failed",
    code: `
const cases = yield* load("cases.ts")
const all = yield* run(cases, { lane: "${lane}", concurrency: 4 })
const red = all.results.filter((one) => one.status !== "pass")
print(all, red[0]?.failures, red[0]?.ladder())`
  },
  {
    topic: "check",
    title: "Check in code what no expectation of a case can say, over the finished call",
    code: `
import { type CaseCheck, type Checks, defineBasicCase } from "@sip/basic-case"
const ringing = defineBasicCase({
  title: "ring in time",
  shape: "basic_call",
  caller: "sip:alice@atlanta.example.com",
  callee: "sip:bob@biloxi.example.com",
  final: [{ field: "status", eq: 200 }],
  claims: { "call-records": { count: 1 } }
})
// One text for each thing wrong; none is a pass
const inTime: CaseCheck = (call) => {
  const rings = call.messages.filter(({ status }) => status === 180)
  const rung = rings.find(({ direction }) => direction === "sent")
  const heard = rings.find(({ direction }) => direction === "received")
  if (rung === undefined || heard === undefined) return ["the ring does not reach the caller"]
  const ms = Math.round((heard.at - rung.at) * 1000)
  return ms <= 500 ? [] : [\`the ring reaches the caller after \${ms} ms\`]
}
const timed = yield* run({ ...ringing, check: inTime }, { lane: "${lane}" })
print(timed, timed.results[0]?.failures)
// To keep it, put all but the run in a file of the workspace, and after it the check by the title of its case:
//   export default [ringing]
//   export const checks: Checks = { "ring in time": inTime }`
  },
  compared(lane, other)
]

const wrongOption = ({ concurrency, times, within }: RunOptions): string | undefined => {
  if (times !== undefined && !(Number.isInteger(times) && times > 0)) return "`times` is a whole number above 0"
  if (concurrency !== undefined && !(Number.isInteger(concurrency) && concurrency > 0)) return "`concurrency` is a whole number above 0"
  if (within !== undefined && !(within > 0)) return "`within` is a number of seconds above 0"
  return undefined
}

const targetOf = (lane: LaneView.View): string => (lane.kind === "hosted" ? lane.sip.description : lane.loaded.lane.description ?? "the system in the process of each case")

const isCases = (cases: Case | ReadonlyArray<Case>): cases is ReadonlyArray<Case> => Array.isArray(cases)

const functionsOf = Effect.fn("RunModule.functionsOf")(function*<C extends Cell, L extends LaneView.View, R>(pack: RunPack<C, L, R>, host: SessionHost) {
  const context = yield* Layer.build(pack.services)
  const runsDirectory = path.join(host.directory, "runs")
  const idle = Duration.fromInputUnsafe((host.options["laneIdle"] ?? IDLE) as Duration.Input)
  const lanes = yield* RunLanes.make<C, L, R>(pack, host, idle)
  const lint = RunCells.linter(host.aside(pack.pivotSchema))
  let count = yield* Effect.flatMap(FileSystem.FileSystem, (fs) => fs.readDirectory(runsDirectory)).pipe(
    Effect.map((entries) => entries.length),
    Effect.orElseSucceed(() => 0),
    Effect.provideContext(context)
  )
  host.stops((target, by) => {
    const lane = /^lane:(.+)$/.exec(target)?.[1]
    return lane === undefined ? Effect.succeed(undefined) : lanes.stopLane(lane, by)
  })

  /** The lane that `name` names, by its id or its short form. */
  const laneOf = Effect.fn("RunModule.laneOf")(function*(name: string) {
    const unknown = (detail: string, next: string) => new LaneUnknown({ lane: name, detail, next })
    const catalog = yield* Effect.mapError(pack.catalog, (why) => unknown(why, "Correct what it names, then run again."))
    const found = catalogLane(pack.hostingOf(undefined).prefix, catalog, name)
    if (found !== undefined) return { catalog, found }
    const refused = LaneCatalog.unloadedRefusal(catalog, name)
    return yield* refused === undefined
      ? unknown(`there is no lane ${name}`, `The lanes are ${LaneCatalog.ids(catalog).join(", ")}.`)
      : unknown(refused, "Correct the lane's file, then run again.")
  })

  const infoOf = Effect.fn("RunModule.infoOf")(function*(view: L) {
    const own = lanes.stateOf(view.id)
    const base = {
      id: view.id,
      clock: view.kind === "simulated" ? "simulated" as const : "real" as const,
      target: targetOf(view),
      concurrency: pacingOf(view).concurrency,
      ...(own?.last === undefined ? {} : { last: own.last })
    }
    if (own !== undefined && own.runs.size > 0) return { ...base, state: "running" as const }
    if (own?.stand !== undefined) return { ...base, state: "idle" as const, detail: "this session keeps it up for the next run" }
    const other = yield* host.aside(RunLanes.othersOn(view, host.id)).pipe(Effect.orElseSucceed(() => undefined))
    return { ...base, ...(other ?? { state: "free" as const }) }
  })

  const functions: Runs = {
    lanes: () =>
      Effect.flatMap(Effect.orElseSucceed(pack.catalog, () => undefined), (catalog) =>
        catalog === undefined ? Effect.succeed([]) : Effect.map(Effect.forEach(catalog.lanes, infoOf), (read): ReadonlyArray<LaneInfo> => [
          ...read,
          ...catalog.unloaded.map(({ id, refusal }) => ({
            id,
            clock: "real" as const,
            target: "",
            concurrency: 0,
            state: "refused" as const,
            detail: refusal.message
          }))
        ])).pipe(Effect.provideContext(context)),
    load: (file) =>
      host.load(file).pipe(
        Effect.mapError((why) => broken(`${file} does not load: ${why}`, "Correct the file and load it again.")),
        Effect.flatMap((exported) =>
          Effect.fromResult(Result.mapError(CaseSource.cellsOf(file, exported), ({ message }) => broken(message, "Correct the file and load it again.")))
        )
      ),
    run: (cases, options) =>
      Effect.gen(function*() {
        const wrong = wrongOption(options)
        if (wrong !== undefined) return yield* broken(wrong, "Correct the option and run again.")
        const asked = isCases(cases) ? cases : [cases]
        if (asked.length === 0) return yield* broken("there is no case to run", "Give one case or more.")
        const { catalog, found } = yield* laneOf(options.lane)
        const within = options.within ?? WITHIN_S
        count += 1
        const directory = path.join(runsDirectory, `${count}-${found.id}`)
        const declared = yield* Effect.mapError(pack.declared, (why) => broken(why, "Correct the workspace's configuration file."))
        const { cells, unclaimed } = yield* RunCells.cellsOf(asked, { compiler: pack.compiler, declared, lint, directory, times: options.times ?? 1, within })
        return yield* lanes.run(found.id, { catalog, cells, unclaimed, declared, directory, within, concurrency: options.concurrency, audio: options.audio })
      }).pipe(Effect.provideContext(context)),
    compare
  }
  return { ...functions }
})

/** The module over `pack`; its examples run on `lane`, and compare it with `other` where the pack has a second one. */
export const sessionModuleOf = <C extends Cell, L extends LaneView.View, R>(
  pack: RunPack<C, L, R>,
  lane: string,
  other?: string
): SessionModule => ({
  name: "runs",
  summary: "run calls against the system of a lane, read what crossed the wire, compare two runs",
  surface: {
    file: fileURLToPath(new URL("./run-surface.ts", import.meta.url)),
    interface: "Runs",
    types: createRequire(import.meta.url).resolve("@sip/rig/call-view")
  },
  examples: examplesOn(lane, other),
  packages: [{ name: "@sip/basic-case", from: SELF }],
  make: (host) => functionsOf(pack, host)
})

export * as RunModule from "./run-module.ts"
