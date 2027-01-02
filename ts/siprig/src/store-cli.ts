/**
 * `siprig-store migrate`, the base image's store command for a pack that
 * ships none: the workspace `SIPRIG_WORKSPACE` names applied to the
 * environment first, so the store is `DATABASE_URL` where exported, else the
 * one its `rig.toml` states (`[database] url`, the container's own or another
 * server); with no workspace, the store `DATABASE_URL` names, as the campaign
 * run reads it, and none where it is unset. That store brought to the store's
 * own schema (`@sip/store` `AutoMigrate` over the store's binding), the
 * database created where missing and, before any pending migration on a store
 * that holds anything, dumped into the workspace's `backups/`; with no
 * workspace, such a store is refused, nothing migrated. A migrated store
 * stating no current population (`@sip/store` `Current`) is given the
 * environment `SIPRIG_ENV` names ("siprig" where it names none) on every
 * branch, the environment a base run records; one it states is kept. A refused `rig.toml`
 * or no store named exits 2, a refused migration 1, each naming why.
 */
import { NodeRuntime, NodeServices } from "@effect/platform-node"
import { Help } from "@sip/cli"
import { AutoMigrate, Current, StoreBinding } from "@sip/store"
import * as Client from "@sip/store/client"
import { DATABASE_URL } from "@sip/workspace/workspace-pack"
import * as Console from "effect/Console"
import * as Effect from "effect/Effect"
import * as Redacted from "effect/Redacted"
import { Command } from "effect/unstable/cli"
import { LAB } from "./base-site-pack.ts"
import { apply, of, PACK } from "./base-workspace.ts"

/** The line a run's applied migrations print as. */
const appliedLine = (applied: ReadonlyArray<readonly [number, string]>): string =>
  applied.length === 0
    ? "[store] schema already current"
    : `[store] applied ${applied.map(([id, name]) => `${id}_${name}`).join(", ")}`

/** A refusal said on stderr, the process exiting `code`. */
const refused = (code: number, ...lines: ReadonlyArray<string>) =>
  Effect.andThen(Effect.forEach(lines, (line) => Console.error(`[store] ${line}`)), Effect.sync(() => (process.exitCode = code)))

/** The current population `(env, every branch)` stated where the store states none: what it stated, undefined where one was stated. */
const populationStated = (env: string) =>
  Effect.gen(function*() {
    const current = yield* Current.Service
    const population: Current.Population = { env, branch: null }
    return yield* current.get.pipe(
      Effect.as(undefined),
      Effect.catchTag("Current.NoCurrentPopulation", () => Effect.as(current.set(population), population))
    )
  }).pipe(Effect.provide(Current.layer))

const migrate = Command.make("migrate", {}, () =>
  Effect.gen(function*() {
    const applied = yield* apply(process.env).pipe(
      Effect.catchTag("HostEnv.Refused", (refusal) => Effect.as(refused(2, refusal.reason), undefined))
    )
    if (applied === undefined) return
    const backups = of(process.env)?.backups
    if (backups === undefined && (process.env[DATABASE_URL] ?? "").trim() === "") {
      return yield* refused(2, `neither ${DATABASE_URL} nor ${PACK.variables.workspace} names a store to migrate`)
    }
    const url = Redacted.value(yield* Client.url)
    const outcome = yield* AutoMigrate.run(url, backups, (file) => Console.log(`[store] backup ${file}`)).pipe(
      Effect.provide(StoreBinding.layer),
      Effect.catchTag("AutoMigrate.Refused", (refusal) => Effect.as(refused(1, refusal.reason), undefined)),
      Effect.catchTag("AutoMigrate.Undumped", (undumped) =>
        Effect.as(
          refused(1, undumped.message, `a workspace's backups/ takes the dump: name one with ${PACK.variables.workspace}`),
          undefined
        ))
    )
    if (outcome === undefined) return
    if (outcome.created) yield* Console.log(`[store] created database ${outcome.database}`)
    for (const { earlier, now } of outcome.renumbered) {
      yield* Console.log(`[store] ${earlier} is ${now} now: recorded under ${earlier}, applied again under ${now}`)
    }
    yield* Console.log(appliedLine(outcome.applied))
    const stated = yield* populationStated(process.env[LAB.variables.environment] || "siprig").pipe(Effect.provide(Client.layerFromUrl(url)))
    if (stated !== undefined) yield* Console.log(`[store] current population: env ${stated.env}, every branch`)
  })).pipe(Help.described(
  "Create the store's database where missing, back it up, and apply the store's schema",
  Help.wrapped(
    "The store is DATABASE_URL's where it is exported, else the workspace's (SIPRIG_WORKSPACE, `[database] url` of its " +
      "rig.toml). One that holds data is dumped into the workspace's backups/ before a pending migration; with no " +
      "workspace to dump into it is refused, nothing migrated. A store that states no current population is given the " +
      "environment SIPRIG_ENV names (`siprig` where it names none)."
  ),
  Help.exits({
    0: "the schema is current",
    1: "the migration was refused, nothing migrated",
    2: "no store is named, or rig.toml does not read"
  })
))

const command = Command.make("siprig-store").pipe(Command.withSubcommands([migrate]))

Command.run(command, { version: "0.0.0" }).pipe(Effect.provide(NodeServices.layer), NodeRuntime.runMain)
