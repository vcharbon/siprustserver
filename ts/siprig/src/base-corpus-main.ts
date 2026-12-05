/**
 * How each of the base's corpus executables runs (`source-cli.ts`,
 * `cut-cli.ts`, `retire-cli.ts`, `delete-cli.ts`, `job-cli.ts`): the
 * workspace `SIPRIG_WORKSPACE` names applied to the environment before the
 * line is parsed, then one `@sip/cli` command over the store the line's roots
 * name and the base's deployment (`base-deployment.ts`) of the pack
 * `SIPRIG_PACK` names, recorded under the environment `SIPRIG_ENV` names
 * (`siprig` where it names none). A pack that does not read fails the
 * command, naming why.
 */
import type { NodeServices } from "@effect/platform-node"
import { Options, Runner, Store, type CliFacts } from "@sip/cli"
import type { Overrides } from "@sip/corpus/paths"
import { Selector } from "@sip/store"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import type * as Option from "effect/Option"
import type { Command } from "effect/unstable/cli"
import * as path from "node:path"
import { manifestOf } from "./base-campaign.ts"
import { BaseDeployment } from "./base-deployment.ts"
import { SIMULATED } from "./base-lane-hosting.ts"
import { LAB } from "./base-site-pack.ts"
import { apply, of as workspaceOf, PACK, packDirOf } from "./base-workspace.ts"

/** The base's corpus executables, as each one's `--help` names the others. */
const EXECUTABLES = ["siprig-source", "siprig-cut", "siprig-job", "siprig-retire", "siprig-delete"]

/** The facts the base's corpus executables state (`@sip/cli` `CliFacts`). */
export const FACTS: CliFacts = {
  defaultLane: SIMULATED,
  hostEnv: { files: [], keys: {}, pathKeys: new Set(), before: (env) => apply(env) },
  frontDoors: `the base's corpus commands: ${EXECUTABLES.join(", ")}`,
  environmentRefusal: () => null,
  invocation: (command) => `siprig-${command}`,
  viewer: () => process.env[PACK.variables.publicUrl] ?? "",
  selectorForms: Selector.formsOf(),
  refusalWhy: (token) => token,
  censusHint: `the workspace's census/ (${PACK.variables.census})`,
  defaultPcaps: () => [],
  where: () => []
}

/** The environment the base's runs are recorded under. */
export const envOf = (env: NodeJS.ProcessEnv): string => env[LAB.variables.environment] || "siprig"

/** The deployment over the pack and workspace this process's environment names. */
export const deployment = Layer.unwrap(
  Effect.gen(function*() {
    const pack = packDirOf(process.env)
    if (pack === undefined) return yield* Effect.fail(new Error("SIPRIG_PACK names no pack"))
    const dir = path.resolve(pack)
    const manifest = yield* Effect.mapError(manifestOf(dir), (reason) => new Error(reason))
    return BaseDeployment.layerOf(
      { env: envOf(process.env), pack: { dir, manifest }, workspace: workspaceOf(process.env)?.root },
      process.env
    )
  })
)

/** What a corpus command's line states of its roots, where it takes them. */
interface RootInput {
  readonly corpus: Option.Option<string>
  readonly sessions: Option.Option<string>
  readonly registry: Option.Option<string>
  readonly repoRoot: Option.Option<string>
}

/** The roots `input` overrides: those its line states, none where its command takes no root. */
const overridesOf = (input: unknown): Overrides =>
  typeof input === "object" && input !== null && "corpus" in input && "sessions" in input
    ? Options.overridesOf(input as RootInput)
    : {}

/** The store over the roots `overrides` name, the base's deployment beneath it. */
export const layerOf = (overrides: Overrides) => Store.layer(overrides, deployment)

/** `command` run as this process's line over the base's deployment. */
export const runCorpus = <Name extends string, Input, E>(
  command: Command.Command<Name, Input, unknown, E, Layer.Success<ReturnType<typeof layerOf>> | NodeServices.NodeServices>
): void => Runner.runMain(FACTS, command, (input: Input) => layerOf(overridesOf(input)))
