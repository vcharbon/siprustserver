/**
 * The base's TOOLS on the corpus route (`@sip/corpus` `Tools`): the
 * extractor `sipflow` ({@link sipflowOf}), `pivot-schema` as the generator's
 * linter (`base-campaign-cells.ts` `pivotSchemaOf`), the plain replay binary as the
 * interpreter, the B2BUA runner as a managed lane's system, each taken as it
 * is where it is a file, never built; the base's case generator
 * (`@sip/corpus` `cut/base-generator.ts`) under the Call-ID derivation the
 * workspace states (`base-workspace.ts` `[cut] call_id_derivation`, `none`
 * where it states none) and, where the workspace holds one, its statement of
 * the system under test's addresses (`sut-statement.json`, `@sip/pipeline`
 * `Sut.StatedSut`); every flows document projecting the headers the base's
 * default leg rules read. An extraction is decided by the extractor's bytes,
 * a cut by the generator's sources, the statement and the workspace's
 * `rig.toml` ({@link decidesOf}).
 */
import { Tools } from "@sip/corpus"
import { BASE } from "@sip/corpus/cut/generator"
import * as LegRules from "@sip/corpus/cut/leg-rules"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import * as fs from "node:fs"
import * as path from "node:path"
import { PIVOT_SCHEMA_VARIABLE, pivotSchemaOf } from "./base-campaign-cells.ts"
import { BIN_DIR_VARIABLE, replayBinaryOf } from "./base-lane-hosting.ts"
import { runnerBinaryOf } from "./base-hosted-lane.ts"

/** The variable naming the extractor ahead of any other place. */
export const SIPFLOW_VARIABLE = "SIPFLOW"

/** The workspace file stating the system under test's addresses, each capture keyed by its name (`@sip/corpus` `Discover.captureOf`). */
export const STATEMENT = "sut-statement.json"

/** How the system under test derives the Call-ID of a leg it dials (`base-generator.ts` `--call-id-derivation`). */
export type Derivation = "none" | "counter-prefix"

/** The extractor `env` names: {@link SIPFLOW_VARIABLE}, else `sipflow` in the binaries' directory, else the release build in `checkout`. */
export const sipflowOf = (env: NodeJS.ProcessEnv, checkout: string): string => {
  const named = env[SIPFLOW_VARIABLE]
  if (named !== undefined && named !== "") return path.resolve(named)
  const dir = env[BIN_DIR_VARIABLE]
  if (dir !== undefined && dir !== "") return path.join(path.resolve(dir), "sipflow")
  return path.join(checkout, "target", "release", "sipflow")
}

/** What the base's tools are made of. */
export interface Places {
  /** The base's tree: the root every decided path is under. */
  readonly checkout: string
  /** The `tsx` the generator runs under. */
  readonly tsx: string
  readonly sipflow: string
  /** The `pivot-schema` the generator lints its documents with. */
  readonly pivotSchema: string
  readonly replay: string
  readonly runner: string
  /** The workspace's root; none where no workspace is named. */
  readonly workspace: string | undefined
  readonly derivation: Derivation
}

/** The places `env` names over the base's tree at `checkout`, with `tsx` and the workspace's derivation. */
export const placesOf = (env: NodeJS.ProcessEnv, checkout: string, tsx: string, workspace: string | undefined, derivation: Derivation): Places => ({
  checkout,
  tsx,
  sipflow: sipflowOf(env, checkout),
  pivotSchema: pivotSchemaOf(env, checkout),
  replay: replayBinaryOf(env, checkout),
  runner: runnerBinaryOf(env, env[BIN_DIR_VARIABLE], checkout),
  workspace,
  derivation
})

/** The workspace's statement of the system under test, where the workspace holds one. */
export const statementOf = (workspace: string | undefined): string | undefined => {
  if (workspace === undefined) return undefined
  const file = path.join(workspace, STATEMENT)
  return fs.existsSync(file) ? file : undefined
}

/** The binary at `file` once it is a file, else why not, naming the variable that names another. */
const readyAt = (tool: string, file: string, variable: string) =>
  Effect.suspend(() =>
    fs.existsSync(file) && fs.statSync(file).isFile()
      ? Effect.succeed(file)
      : Effect.fail(new Tools.ToolUnavailable({ tool, detail: `no binary at ${file}: build it, or name one with ${variable}` }))
  )

/** The generator's command line: the base generator under `tsx`, its derivation and the statement where one is held. */
export const generatorOf = (places: Places): Tools.Generator => {
  const statement = statementOf(places.workspace)
  return {
    argv: [
      places.tsx,
      path.join(BASE.cwd, "src", "cut", "base-generator.ts"),
      "--call-id-derivation",
      places.derivation,
      ...(statement === undefined ? [] : ["--stated-sut", statement])
    ],
    cwd: BASE.cwd
  }
}

/** The packages of the base's tree, by their directory under `ts/`, whose sources the base generator runs. */
const GENERATOR_PACKAGES = ["corpus", "pipeline", "contracts", "driver", "toolchain"]

/**
 * The paths under the base's tree that decide an extraction and a cut over
 * `places`: the extractor's bytes; the generator's packages, its linter's
 * bytes, its default leg rules, the workspace's statement and its `rig.toml`
 * (the derivation).
 */
export const decidesOf = (places: Places): Tools.Decides => {
  const statement = statementOf(places.workspace)
  const workspaceFiles = places.workspace === undefined
    ? []
    : [...(statement === undefined ? [] : [statement]), path.join(places.workspace, "rig.toml")]
  return {
    root: places.checkout,
    extraction: [path.relative(places.checkout, places.sipflow)],
    cut: [
      ...GENERATOR_PACKAGES.map((name) => path.join("ts", name, "src")),
      path.relative(places.checkout, places.pivotSchema),
      path.relative(places.checkout, LegRules.DEFAULT_RULES),
      ...workspaceFiles.map((file) => path.relative(places.checkout, file))
    ]
  }
}

/** The base's tools over `places`. */
export const layerOf = (places: Places) =>
  Layer.effect(
    Tools.Service,
    Effect.map(LegRules.legRulesOf(LegRules.DEFAULT_RULES), (rules) =>
      Tools.Service.of({
        ready: (tool) =>
          tool === "extractor"
            ? readyAt(tool, places.sipflow, SIPFLOW_VARIABLE)
            : tool === "linter"
            ? readyAt(tool, places.pivotSchema, PIVOT_SCHEMA_VARIABLE)
            : tool === "interpreter"
            ? readyAt(tool, places.replay, "REPLAY_BIN")
            : readyAt(tool, places.runner, "B2BUA_RUNNER_BIN"),
        generator: Effect.sync(() => generatorOf(places)),
        measure: Effect.fail(new Tools.ToolUnavailable({ tool: "measure", detail: "the base measures no phase" })),
        compileMs: Effect.succeed(0),
        decides: Effect.sync(() => decidesOf(places)),
        reading: [],
        emitHeaders: LegRules.headersOf(rules)
      }))
  )

export * as BaseTools from "./base-tools.ts"
