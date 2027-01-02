/**
 * `siprig-fuzz`, the entry point of a fuzz job (`fuzz-job.ts`): calls drawn
 * from a seed (docs/testing/callfuzz.md) on one lane of the pack `SIPRIG_PACK`
 * names, or of the workspace `SIPRIG_WORKSPACE` names, whose file says how
 * they run there (`[fuzz]`).
 *
 *   siprig-fuzz --lane <id> [--calls <n>] [--cps <n>] [--cells <words>] [--seed <seed>] [--audio | --no-audio] [--job <id>]
 *
 * With no `--job` the run makes its own row. The binaries are found as
 * `fuzz-generator.ts` states.
 *
 * Exit 0 no call failed, 1 one did or the system ended, 2 the calls were not
 * placed or not judged.
 */
import { NodeRuntime, NodeServices } from "@effect/platform-node"
import { asJob } from "@sip/campaign-runner/job"
import { Help } from "@sip/cli"
import { Job, JobStart, LaneHosting } from "@sip/corpus"
import { LaneCatalog } from "@sip/rig"
import { Jobs, SchemaState, StoreBinding } from "@sip/store"
import * as Client from "@sip/store/client"
import * as Console from "effect/Console"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import * as Option from "effect/Option"
import * as Result from "effect/Result"
import { Command, Flag } from "effect/unstable/cli"
import * as path from "node:path"
import { layerOf } from "./base-campaign-services.ts"
import { catalogOf, manifestOf } from "./base-campaign.ts"
import { runnerBinaryOf } from "./base-hosted-lane.ts"
import { BIN_DIR_VARIABLE, deploymentOf, replayBinaryOf } from "./base-lane-hosting.ts"
import { CHECKOUT, LAB, sessionsOf } from "./base-site-pack.ts"
import { apply, of, PACK_VARIABLE, packDirOf } from "./base-workspace.ts"
import { FuzzGenerator } from "./fuzz-generator.ts"
import { FuzzJob, VERB } from "./fuzz-job.ts"
import { FuzzLane } from "./fuzz-lane.ts"

const refused = (error: string | { readonly message: string }) => Console.error(`${VERB}: ${typeof error === "string" ? error : error.message}`)

const saying = ({ detail, next }: FuzzLane.Refused) => new Error(`${detail}. ${next}`)

const command = Command.make("siprig-fuzz", {
  lane: Flag.string("lane").pipe(Flag.withDescription("The lane to call")),
  calls: Flag.integer("calls").pipe(Flag.withDescription("How many calls"), Flag.withDefault(100)),
  cps: Flag.float("cps").pipe(Flag.withDescription("Calls a second"), Flag.withDefault(5)),
  cells: Flag.string("cells").pipe(Flag.withDescription("The cells to draw among, in the words of a draw (every cell where none is named)"), Flag.withDefault("")),
  seed: Flag.string("seed").pipe(Flag.withDescription("The seed the calls are drawn from"), Flag.withDefault("1")),
  audio: Flag.boolean("audio").pipe(Flag.withDescription("The parties talk, and what each heard is judged (as the lane's file says where neither this nor --no-audio is given)"), Flag.optional),
  job: Flag.integer("job").pipe(Flag.withDescription("The fuzz job row this run closes"), Flag.optional)
}, ({ audio: said, job, lane, ...drawn }) =>
  Effect.gen(function*() {
    const asked = Option.getOrUndefined(said)
    const launched = Option.getOrUndefined(job)
    const prepared = Effect.gen(function*() {
      yield* Effect.mapError(apply(process.env), ({ reason }) => reason)
      const named = packDirOf(process.env)
      if (named === undefined) return yield* Effect.fail(`${PACK_VARIABLE} names no pack`)
      const pack = path.resolve(named)
      const manifest = yield* manifestOf(pack)
      return { pack, manifest }
    })
    const { manifest, pack } = yield* prepared
    const env = process.env[LAB.variables.environment] || "siprig"
    const sessions = sessionsOf(process.env)
    const client = SchemaState.guarded(Client.layer).pipe(Layer.provide(StoreBinding.layer))
    const body = Effect.gen(function*() {
      const jobs = yield* Jobs.Service
      const read = yield* Effect.result(Effect.gen(function*() {
        const catalog = yield* catalogOf(pack, manifest, of(process.env)?.root)
        const found = LaneCatalog.find(catalog, lane)
        if (found === undefined) return yield* Effect.fail(new Error(LaneCatalog.unloadedRefusal(catalog, lane) ?? `there is no lane ${lane} (lanes: ${LaneCatalog.ids(catalog).join(", ")})`))
        const fuzzed = FuzzLane.fuzzedOf(found)
        if (Result.isFailure(fuzzed)) return yield* Effect.fail(saying(fuzzed.failure))
        return { catalog, fuzzed: fuzzed.success }
      }))
      const audio = Result.isSuccess(read) ? FuzzGenerator.isAudioChecked(read.success.fuzzed.fuzz, asked) : asked ?? false
      const ask = { ...drawn, audio }
      const id = yield* JobStart.runningAs(launched, "fuzz", { lane, ...ask })
      const calls = Effect.gen(function*() {
        const { catalog, fuzzed } = yield* Effect.fromResult(read)
        const binaries = yield* Effect.mapError(FuzzGenerator.programsOf(fuzzed, FuzzGenerator.binariesOf(process.env, CHECKOUT), process.env["PATH"] ?? ""), saying)
        const deployment = deploymentOf(catalog, {
          replay: replayBinaryOf(process.env, CHECKOUT),
          runner: runnerBinaryOf(process.env, process.env[BIN_DIR_VARIABLE], CHECKOUT)
        })
        return yield* FuzzJob.run(jobs, id, fuzzed, ask, binaries, FuzzJob.directoryOf(Job.jobDir(sessions, id))).pipe(
          Effect.provide(LaneHosting.layerWith(deployment))
        )
      }).pipe(Effect.catch((error) => Effect.as(refused(error), 2 as const)))
      return yield* asJob(VERB, id, undefined, () => calls)
    })
    process.exitCode = yield* body.pipe(Effect.provide(layerOf(client, sessions, { env, checkout: CHECKOUT, pack: { dir: pack, manifest } })))
  }).pipe(
    Effect.catch((error) => Effect.andThen(refused(error), Effect.sync(() => (process.exitCode = 2))))
  )).pipe(Command.withDescription([
  "Place calls drawn from a seed on a lane, and judge them",
  Help.wrapped(
    "The lane's file says in [fuzz] how the calls reach its system. The run is a job of the store: its log lists the ways " +
      "calls failed, its fuzz/ directory keeps the calls. The same seed, cells and count draw the same calls again."
  ),
  Help.exits({
    0: "no call failed",
    1: "a call failed, or the system ended",
    2: "the calls were not placed or not judged, saying why"
  })
].join("\n\n")))

Command.run(command, { version: "0.0.0" }).pipe(Effect.provide(NodeServices.layer), NodeRuntime.runMain)
