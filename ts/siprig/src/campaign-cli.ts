/**
 * `siprig-campaign run`, the base image's campaign run for a pack that ships
 * no run verb of its own (`base-campaign.ts`): the pack `SIPRIG_PACK` names,
 * the workspace `SIPRIG_WORKSPACE` names applied to the environment first
 * (its store, its site's address), its lanes in place of the pack's
 * (`base-campaign.ts` `lanesRootOf`), its run directory under the
 * workspace's `runs/_campaign/` (the checkout's `rig-work/campaign/` with no
 * workspace), the report's links to the site the workspace serves or the
 * environment states (`SIPRIG_SITE_URL`, `SIPRIG_SITE_PORT`), none where
 * neither does (`@sip/campaign-runner` `site.ts`), the store `DATABASE_URL`
 * names guarded against a pending migration, the environment `SIPRIG_ENV` names
 * (`siprig` where it names none), the plain replay binary, the B2BUA runner
 * and `pivot-schema` as `base-lane-hosting.ts`, `base-hosted-lane.ts` and
 * `base-campaign-cells.ts` find them.
 *
 *   siprig-campaign run [--lanes <a,b>] [--out <dir>] [--junit <file>] [--job <id>] [--collection <level>] [--setup <op,op>]
 *     [--sources <module,module>] [--overlays <dir>] [--audio none|failing|all]
 *   siprig-campaign validate [--out <dir> [--expand]] [--sources <module,module>]
 *
 * `validate` compiles and checks the cases a run would read, with no lane, no
 * store and no call (`base-campaign-validate.ts`): exit 0 with no problem, 1
 * with one (a line each), 2 where the line is refused.
 * `--sources` names the case sources the run reads in place of those its
 * manifest names: a relative path is in the pack, refused where it leads out
 * of it once its links are followed; an absolute one, a cut's output say, is
 * taken as named.
 * `--overlays` names a directory of partial run overlays a pack writes before
 * the run, `<lane>/<cell id>.json`, each merged over the overlay the run
 * compiles for that cell on that lane (`@sip/campaign-runner` `overlays`):
 * the headers a pack stamps on one call's dial, say.
 * `--audio` names what each cell played in shape mode keeps of what its
 * listeners heard: one WAV per stream in its bundle, `none` (the default)
 * keeping none, `failing` those of a cell whose final status fails, `all`
 * every cell's (`@sip/campaign-runner` `kept-audio`); another word refuses
 * the line.
 * `--setup` names the operations of the rig path the run injects before its
 * cells and heals at its end (ADR-0060 appendix §7): a pack's campaign is
 * the base's one campaign, so its setup is the run's to name.
 *
 * Exit 0 every cell passed, 1 one failed, 2 one errored, a phase did not run,
 * the line or the configuration was refused, or the store was unreachable.
 */
import { NodeRuntime, NodeServices } from "@effect/platform-node"
import * as KeptAudio from "@sip/campaign-runner/kept-audio"
import { siteOf } from "@sip/campaign-runner/site"
import { collectionFlag } from "@sip/cli/flags"
import { SchemaState, StoreBinding } from "@sip/store"
import * as Client from "@sip/store/client"
import * as Console from "effect/Console"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import * as Option from "effect/Option"
import { Command, Flag } from "effect/unstable/cli"
import * as path from "node:path"
import { BaseCampaign, manifestOf } from "./base-campaign.ts"
import { pivotSchemaOf } from "./base-campaign-cells.ts"
import { BaseCampaignValidate } from "./base-campaign-validate.ts"
import { layerOf } from "./base-campaign-services.ts"
import { runnerBinaryOf } from "./base-hosted-lane.ts"
import { BIN_DIR_VARIABLE, replayBinaryOf } from "./base-lane-hosting.ts"
import { CHECKOUT, LAB } from "./base-site-pack.ts"
import { apply, of, PACK, packDirOf } from "./base-workspace.ts"

const VERB = "siprig-campaign run"
const VALIDATE = "siprig-campaign validate"

/** The names a comma-separated `--setup` or `--sources` states, in order; none where it is absent. */
const namesOf = (stated: string | undefined): ReadonlyArray<string> =>
  (stated ?? "").split(",").map((name) => name.trim()).filter((name) => name !== "")

/** The refusal of a `verb` line: `reason` on stderr, exit code 2. */
const failOf = (verb: string) => (reason: string) =>
  Effect.andThen(Console.error(`${verb}: ${reason}`), Effect.sync(() => (process.exitCode = 2)))

const fail = failOf(VERB)

const run = Command.make("run", {
  lanes: Flag.string("lanes").pipe(Flag.withDescription("The lanes to run on, comma-separated (every lane where none is named)"), Flag.optional),
  out: Flag.string("out").pipe(Flag.withDescription("The run's directory"), Flag.optional),
  junit: Flag.string("junit").pipe(Flag.withDescription("Write a JUnit XML report here"), Flag.optional),
  job: Flag.integer("job").pipe(Flag.withDescription("The campaign job row this run closes"), Flag.optional),
  collection: collectionFlag,
  setup: Flag.string("setup").pipe(
    Flag.withDescription("The operations injected before the cells and healed at the end, comma-separated (none where none is named)"),
    Flag.optional
  ),
  sources: Flag.string("sources").pipe(
    Flag.withDescription("The case source modules to read, paths in the pack, comma-separated (the manifest's where none is named)"),
    Flag.optional
  ),
  overlays: Flag.string("overlays").pipe(
    Flag.withDescription("The directory of partial run overlays, <lane>/<cell id>.json, each merged over its cell's on that lane (none where none is named)"),
    Flag.optional
  ),
  audio: Flag.string("audio").pipe(
    Flag.withDescription("What each listener of a shape-mode cell heard, kept as one WAV per stream in its bundle: none (the default), failing or all"),
    Flag.optional
  )
}, (input) =>
  Effect.gen(function*() {
    const audio = Option.getOrUndefined(input.audio)
    if (audio !== undefined && !KeptAudio.isLevel(audio)) {
      return yield* fail(`--audio ${audio}: the level is none, failing or all`)
    }
    const applied = yield* apply(process.env).pipe(
      Effect.catchTag("HostEnv.Refused", (refused) => Effect.as(fail(refused.reason), undefined))
    )
    if (applied === undefined) return
    const pack = packDirOf(process.env)
    if (pack === undefined) return yield* fail("SIPRIG_PACK names no pack")
    const manifest = yield* manifestOf(path.resolve(pack)).pipe(Effect.result)
    if (manifest._tag === "Failure") return yield* fail(manifest.failure)
    const layout = of(process.env)
    const site = yield* siteOf({ ...PACK.variables, defaultPort: PACK.sitePort }, process.env, layout !== undefined).pipe(Effect.result)
    if (site._tag === "Failure") return yield* fail(site.failure)
    const env = process.env[LAB.variables.environment] || "siprig"
    const sessions = layout?.runs ?? process.env[PACK.variables.sessions] ?? LAB.roots.sessions
    const client = SchemaState.guarded(Client.layer).pipe(Layer.provide(StoreBinding.layer))
    const code = yield* BaseCampaign.run({
      pack: path.resolve(pack),
      workspace: layout?.root,
      lanes: Option.getOrUndefined(input.lanes),
      out: Option.getOrUndefined(input.out),
      runs: layout === undefined ? path.join(CHECKOUT, "rig-work", "campaign") : path.join(layout.runs, "_campaign"),
      junit: Option.getOrUndefined(input.junit),
      job: Option.getOrUndefined(input.job),
      env,
      site: site.success,
      replay: replayBinaryOf(process.env, CHECKOUT),
      runner: runnerBinaryOf(process.env, process.env[BIN_DIR_VARIABLE], CHECKOUT),
      pivotSchema: pivotSchemaOf(process.env, CHECKOUT),
      collection: Option.getOrUndefined(input.collection),
      setup: namesOf(Option.getOrUndefined(input.setup)),
      sources: Option.getOrUndefined(Option.map(input.sources, namesOf)),
      overlays: Option.getOrUndefined(input.overlays),
      audio
    }).pipe(
      Effect.provide(layerOf(client, sessions, { env, checkout: CHECKOUT, pack: { dir: path.resolve(pack), manifest: manifest.success } })),
      Effect.catchCause((cause) => Effect.as(Console.error(`${VERB}: the store: ${String(cause)}`), 2 as const))
    )
    process.exitCode = code
  })).pipe(Command.withDescription("Run every case the pack's case sources yield on its lanes, recorded in the store"))

const validate = Command.make("validate", {
  out: Flag.string("out").pipe(
    Flag.withDescription("Keep the compiled cells under <dir>/cells/, with cells.json and validation.json beside them"),
    Flag.optional
  ),
  expand: Flag.boolean("expand").pipe(
    Flag.withDescription("With --out, write each cell's expanded.json: its legs' messages and checks, its step graph, timers and claims"),
    Flag.withDefault(false)
  ),
  sources: Flag.string("sources").pipe(
    Flag.withDescription("The case source modules to read, paths in the pack, comma-separated (the manifest's where none is named)"),
    Flag.optional
  )
}, (input) =>
  Effect.gen(function*() {
    const refuse = failOf(VALIDATE)
    const applied = yield* apply(process.env).pipe(
      Effect.catchTag("HostEnv.Refused", (refused) => Effect.as(refuse(refused.reason), undefined))
    )
    if (applied === undefined) return
    const pack = packDirOf(process.env)
    if (pack === undefined) return yield* refuse("SIPRIG_PACK names no pack")
    const code = yield* BaseCampaignValidate.validate({
      pack: path.resolve(pack),
      workspace: of(process.env)?.root,
      out: Option.getOrUndefined(input.out),
      expand: input.expand,
      pivotSchema: pivotSchemaOf(process.env, CHECKOUT),
      sources: Option.getOrUndefined(Option.map(input.sources, namesOf))
    })
    process.exitCode = code
  })).pipe(Command.withDescription("Compile and check the pack's cases with no lane, no store and no call: one line per problem"))

const command = Command.make("siprig-campaign").pipe(Command.withSubcommands([run, validate]))

Command.run(command, { version: "0.0.0" }).pipe(Effect.provide(NodeServices.layer), NodeRuntime.runMain)
