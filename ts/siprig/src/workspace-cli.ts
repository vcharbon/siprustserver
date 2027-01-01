/**
 * `siprig-workspace`, the base image's workspace command for a pack that
 * ships none (`base-workspace.ts`):
 *
 *   siprig-workspace init <dir> [--mcp]   every fixed subdirectory, a commented rig.toml, an empty census run;
 *                                         --mcp: the [mcp] table of the rig.toml it writes is on
 *   siprig-workspace check [<dir>]  rig.toml validated, the rig path loaded, the environment rig.toml states printed
 *   siprig-workspace check --config-only [<dir>]   rig.toml alone validated (before init), the environment printed
 *
 * `check` reads `SIPRIG_WORKSPACE` where no directory is named. A refused
 * `rig.toml` exits 2 naming the file and the key; a rig path plug-in the rig
 * refuses (the pack's `SIPRIG_PACK`, then the workspace's) exits 2 naming its
 * file, so the container's first step stops it before the site starts.
 */
import { NodeRuntime, NodeServices } from "@effect/platform-node"
import { Help } from "@sip/cli"
import { Cli, Init } from "@sip/workspace"
import * as Clock from "effect/Clock"
import * as Console from "effect/Console"
import * as Effect from "effect/Effect"
import { Argument, Command } from "effect/unstable/cli"
import { configOf, PACK, TEMPLATE, verifyRigPath } from "./base-workspace.ts"

const PROGRAM = "siprig-workspace"

const init = Command.make("init", {
  mcp: Cli.mcpFlag,
  dir: Argument.string("dir").pipe(Argument.withDescription("The workspace directory, made where missing"))
}, (input) =>
  Effect.gen(function*() {
    const made = yield* Init.prepare(PACK, { template: Cli.templateOf(TEMPLATE, input.mcp), placed: {} }, input.dir, yield* Clock.currentTimeMillis)
    for (const line of Cli.madeLines(made)) yield* Console.log(line)
    if (input.mcp) yield* Cli.mcpKept(made)
    yield* Console.log(`${PACK.variables.workspace}=${made.layout.root}`)
  })).pipe(Help.described("Make a workspace ready; what it holds is kept", Cli.INIT_READING))

const command = Command.make(PROGRAM).pipe(Command.withSubcommands([init, Cli.check(PACK, configOf, PROGRAM, verifyRigPath(process.env))]))

Command.run(command, { version: "0.0.0" }).pipe(Effect.provide(NodeServices.layer), NodeRuntime.runMain)
