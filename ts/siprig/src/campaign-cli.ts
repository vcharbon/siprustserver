/**
 * `siprig-campaign run`, the base image's campaign run for a pack that ships
 * no run verb of its own (`base-campaign.ts`): the pack `SIPRIG_PACK` names,
 * the workspace `SIPRIG_WORKSPACE` names applied to the environment first
 * (its store, its site's address), its lanes in place of the pack's
 * (`base-campaign.ts` `catalogOf`), its run directory under the
 * workspace's `runs/_campaign/` (the checkout's `rig-work/campaign/` with no
 * workspace), the report's links to the site the environment states, the
 * workspace applied (`SIPRIG_SITE_URL`, `SIPRIG_SITE_PORT`), none where it
 * states neither (`@sip/campaign-runner` `site.ts`), the store `DATABASE_URL`
 * names guarded against a pending migration, the environment `SIPRIG_ENV` names
 * (`siprig` where it names none), the plain replay binary, the B2BUA runner
 * and `pivot-schema` as `base-lane-hosting.ts`, `base-hosted-lane.ts` and
 * `base-campaign-cells.ts` find them.
 *
 *   siprig-campaign run [--campaign <name>] [--lanes <a,b>] [--out <dir>] [--junit <file>] [--job <id>] [--collection <level>]
 *     [--setup <op,op>] [--sources <module,module>] [--overlays <dir>] [--audio none|failing|all]
 *     [--case <ref> [--subcase <id>]] [--allow <tag,tag>] [--recreate]
 *   siprig-campaign validate [--out <dir> [--expand]] [--sources <module,module>]
 *
 * `--campaign` names a campaign of the pack's manifest or of the workspace's
 * configuration file (`base-campaigns.ts`): the run is recorded under its
 * name, and reads its sources and takes its lanes and its setup where the line
 * names none, its tags allowed; a name neither declares refuses the line. With none named, the run is recorded under the
 * pack's name, over its manifest's case sources. `--case` (and `--subcase`)
 * keep one case's cells, the run recorded partial under that scope;
 * `--allow` names the tags the run takes on the lanes that exclude them;
 * `--recreate` rebuilds nothing, the base provisioning nothing. These are the
 * flags a campaign job started from the site carries.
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
 * listeners heard, one WAV per stream and one per listener in its bundle:
 * `none` (the default) keeping none, `failing` those of a cell whose final
 * status fails, `all` every cell's (`@sip/campaign-runner` `kept-audio`);
 * another word refuses the line.
 * `--setup` names the operations of the rig path the run injects before its
 * cells and heals at its end (ADR-0060): a pack's campaign is
 * the base's one campaign, so its setup is the run's to name.
 * A case file of the workspace imports by name what a session offers it, with
 * no package beside it (`case-imports.ts`).
 *
 * Exit 0 every cell passed, 1 one failed, 2 one errored, a phase did not run,
 * the line or the configuration was refused, or the store was unreachable.
 */
import { NodeRuntime, NodeServices } from "@effect/platform-node"
import * as KeptAudio from "@sip/campaign-runner/kept-audio"
import { onlyOf } from "@sip/campaign-runner/scope"
import { allowOf } from "@sip/campaign-runner/selection"
import { siteOf } from "@sip/campaign-runner/site"
import { Help } from "@sip/cli"
import { collectionFlag } from "@sip/cli/flags"
import { importsOf } from "@sip/rig/pack"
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
import { namedOf } from "./base-campaigns.ts"
import { layerOf } from "./base-campaign-services.ts"
import { runnerBinaryOf } from "./base-hosted-lane.ts"
import { BIN_DIR_VARIABLE, replayBinaryOf } from "./base-lane-hosting.ts"
import { CHECKOUT, LAB, sessionsOf } from "./base-site-pack.ts"
import { apply, of, PACK, packDirOf } from "./base-workspace.ts"
import { offerImports } from "./case-imports.ts"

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
    Flag.withDescription("The case source modules to read, each a path in the pack or an absolute one, comma-separated (the manifest's where none is named)"),
    Flag.optional
  ),
  overlays: Flag.string("overlays").pipe(
    Flag.withDescription("The directory of partial run overlays, <lane>/<cell id>.json, each merged over its cell's on that lane (none where none is named)"),
    Flag.optional
  ),
  audio: Flag.string("audio").pipe(
    Flag.withDescription("What each listener of a shape-mode cell heard, kept in its bundle as one WAV per stream and one per listener, as long as the call: none (the default), failing or all"),
    Flag.optional
  ),
  campaign: Flag.string("campaign").pipe(
    Flag.withDescription("The campaign of the pack or of the workspace that the run is recorded under, its sources and lanes where none is named (the pack's name, its manifest's sources and every lane where none is named)"),
    Flag.optional
  ),
  case: Flag.string("case").pipe(Flag.withDescription("Run this case alone, by its ref"), Flag.optional),
  subcase: Flag.string("subcase").pipe(Flag.withDescription("Run this sub-case of --case alone"), Flag.optional),
  allow: Flag.string("allow").pipe(
    Flag.withDescription("The case tags the run takes on the lanes that exclude them, comma-separated"),
    Flag.optional
  ),
  recreate: Flag.boolean("recreate").pipe(
    Flag.withDescription("Rebuild the system's data first: the base provisions none, so nothing is rebuilt"),
    Flag.withDefault(false)
  )
}, (input) =>
  Effect.gen(function*() {
    const audio = Option.getOrUndefined(input.audio)
    if (audio !== undefined && !KeptAudio.isLevel(audio)) {
      return yield* fail(`--audio ${audio}: the level is none, failing or all`)
    }
    const only = onlyOf(Option.getOrUndefined(input.case), Option.getOrUndefined(input.subcase))
    if (typeof only === "string") return yield* fail(only)
    const applied = yield* apply(process.env).pipe(
      Effect.catchTag("HostEnv.Refused", (refused) => Effect.as(fail(refused.reason), undefined))
    )
    if (applied === undefined) return
    const pack = packDirOf(process.env)
    if (pack === undefined) return yield* fail("SIPRIG_PACK names no pack")
    const manifest = yield* manifestOf(path.resolve(pack)).pipe(Effect.result)
    if (manifest._tag === "Failure") return yield* fail(manifest.failure)
    offerImports(of(process.env)?.root, importsOf(path.resolve(pack), manifest.success))
    const named = Option.getOrUndefined(input.campaign)
    const layout = of(process.env)
    const found = named === undefined ? undefined : yield* namedOf(manifest.success, layout?.root, named).pipe(Effect.result)
    if (found?._tag === "Failure") return yield* fail(found.failure)
    const campaign = found?.success
    const site = yield* siteOf({ ...PACK.variables, defaultPort: PACK.sitePort }, process.env).pipe(Effect.result)
    if (site._tag === "Failure") return yield* fail(site.failure)
    const env = process.env[LAB.variables.environment] || "siprig"
    const sessions = sessionsOf(process.env)
    const client = SchemaState.guarded(Client.layer).pipe(Layer.provide(StoreBinding.layer))
    const code = yield* BaseCampaign.run({
      pack: path.resolve(pack),
      workspace: layout?.root,
      campaign: campaign?.name,
      lanes: Option.getOrUndefined(input.lanes) ?? campaign?.lanes?.join(","),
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
      setup: Option.getOrUndefined(Option.map(input.setup, namesOf)) ?? campaign?.setup ?? [],
      sources: Option.getOrUndefined(Option.map(input.sources, namesOf)) ?? campaign?.cases,
      overlays: Option.getOrUndefined(input.overlays),
      audio,
      only,
      allow: [...new Set([...(campaign?.allow ?? []), ...allowOf(Option.getOrElse(input.allow, () => ""))])]
    }).pipe(
      Effect.provide(layerOf(client, sessions, { env, checkout: CHECKOUT, pack: { dir: path.resolve(pack), manifest: manifest.success } })),
      Effect.catchCause((cause) => Effect.as(Console.error(`${VERB}: the store: ${String(cause)}`), 2 as const))
    )
    process.exitCode = code
  })).pipe(Help.described(
  "Run every case the pack's case sources yield on its lanes, recorded in the store",
  Help.wrapped(
    "The lanes are the workspace's, or the pack's with no workspace. The run is kept in the store under --campaign's name, " +
      "else the pack's, and its `summary:` line names its page of the site. Its directory is under the workspace's " +
      "runs/_campaign/. The operations of --setup are healed at the end, a run stopped by a signal included."
  ),
  Help.wrapped(
    "A cell that --case or --allow does not take, and whose tag its lane excludes, is skipped; so is one whose lane lacks " +
      "what its case needs."
  ),
  Help.exits({
    0: "every cell passed or was skipped",
    1: "a cell failed",
    2: "a cell ended in an error, a phase did not run, the line or the configuration was refused, or the store did not answer"
  })
))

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
    Flag.withDescription("The case source modules to read, each a path in the pack or an absolute one, comma-separated (the manifest's where none is named)"),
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
    const manifest = yield* manifestOf(path.resolve(pack)).pipe(Effect.result)
    if (manifest._tag === "Failure") return yield* refuse(manifest.failure)
    offerImports(of(process.env)?.root, importsOf(path.resolve(pack), manifest.success))
    const code = yield* BaseCampaignValidate.validate({
      pack: path.resolve(pack),
      workspace: of(process.env)?.root,
      out: Option.getOrUndefined(input.out),
      expand: input.expand,
      pivotSchema: pivotSchemaOf(process.env, CHECKOUT),
      sources: Option.getOrUndefined(Option.map(input.sources, namesOf))
    })
    process.exitCode = code
  })).pipe(Help.described(
  "Compile and check the pack's cases with no lane, no store and no call: one line per problem",
  Help.wrapped(
    "Run it before a run. A problem is a line on stderr, `<level> <file> [<sub-case>]: <message>`: `compile`, a case that " +
      "does not load or is refused; `schema`, a compiled document its schema or its lint refuses; `consistency`, two " +
      "cells under one id. A `note:` line says what only a run settles."
  ),
  Help.exits({ 0: "no problem", 1: "a problem", 2: "the line or the configuration is refused" })
))

const command = Command.make("siprig-campaign").pipe(Command.withSubcommands([run, validate]))

Command.run(command, { version: "0.0.0" }).pipe(Effect.provide(NodeServices.layer), NodeRuntime.runMain)
