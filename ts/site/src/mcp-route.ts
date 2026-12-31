/**
 * `/mcp`: the rig driven by an agent (ADR-0092), served where the site has a
 * workspace whose configuration file has an `[mcp]` table, and a 404 anywhere
 * else. The file is read when the site starts. The sessions stand under the
 * workspace's session tree, so another site over the same workspace finds them.
 */
import { McpSettings } from "@sip/workspace"
import { Duration, Effect, Layer } from "effect"
import { McpProtocol, McpServer } from "effect/unstable/ai"
import { HttpRouter, HttpServerResponse } from "effect/unstable/http"
import { ViewerConfig } from "./config.ts"
import { JobConsole } from "./jobs.ts"
import { guard } from "./mcp-guard.ts"
import { McpSessions } from "./mcp-sessions.ts"
import { McpToken } from "./mcp-token.ts"
import { McpTools } from "./mcp-tools.ts"
import { RIG } from "./site-name.ts"
import { SitePack } from "./site-pack.ts"

const PATH = "/mcp"

const Off = HttpRouter.add("*", PATH, HttpServerResponse.empty({ status: 404 }))

/** The name of the option a session's modules read how long a lane stands unused from, a `Duration.Input`. */
export const LANE_IDLE = "laneIdle"

/** The route, its sessions serving the files `modules` beside the general functions, each exporting a `sessionModule`. */
export const layer = (modules: ReadonlyArray<string> = []) =>
  Layer.unwrap(
    Effect.gen(function*() {
      const config = yield* ViewerConfig.Service
      const { workspace } = config
      const settings = workspace === undefined ? undefined : yield* McpSettings.of(workspace)
      if (workspace === undefined || settings === undefined) return Off
      const { lab } = yield* SitePack.Service
      const token = yield* McpToken.tokenOf(workspace.root, settings.tokenFile)
      const sessions = yield* McpSessions.make(
        process.env[lab.workspace.variables.sessions] ?? workspace.runs,
        {
          workspace: workspace.root,
          modules,
          idle: settings.sessionIdle,
          options: { [LANE_IDLE]: `${Duration.toMillis(settings.laneIdle)} millis` }
        },
        yield* JobConsole.Service
      )
      yield* Effect.logInfo(`MCP server on ${config.publicUrl}${PATH}. Its token is in ${settings.tokenFile}: whoever holds it has a shell on this machine`)
      return McpTools.layer(sessions, config.publicUrl).pipe(
        Layer.provide(McpServer.layerHttp({
          name: RIG,
          version: "0.0.0",
          path: PATH,
          protocols: [McpProtocol.v2025_11_25, McpProtocol.v2025_06_18, McpProtocol.v2025_03_26]
        })),
        Layer.provide(guard(token, settings.tokenFile).layer)
      )
    })
  )

export * as McpRoute from "./mcp-route.ts"
