/** A client of the site's MCP server over HTTP, on a workspace of the test's own. */
import { NodeServices } from "@effect/platform-node"
import { SessionClient } from "@sip/session"
import { Layout } from "@sip/workspace"
import { Effect, Exit, Layer, Scope } from "effect"
import { HttpClient, HttpClientRequest } from "effect/unstable/http"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { PACK, values } from "./fixture-pack.ts"
import { type Members, site } from "./server.ts"

const layoutOf = (root: string): Layout.Base =>
  Layout.layoutOf({ ...PACK.lab.workspace, configFile: "rig.toml", directories: {} }, root)

/** Runs `test` in a new workspace whose file holds `config`; every session left there is stopped. */
export const inWorkspace = <A, E>(config: string, test: (root: string) => Effect.Effect<A, E, Scope.Scope>): Promise<A> =>
  Effect.gen(function*() {
    const root = yield* Effect.acquireRelease(
      Effect.sync(() => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "mcp-")))),
      (dir) =>
        Effect.gen(function*() {
          const runs = path.join(dir, "runs")
          yield* Effect.forEach(yield* SessionClient.running(runs), ({ id }) => Effect.ignore(SessionClient.stop(runs, id, id)))
          fs.rmSync(dir, { recursive: true, force: true })
        })
    )
    fs.writeFileSync(path.join(root, "rig.toml"), config)
    return yield* test(root)
  }).pipe(Effect.scoped, Effect.provide(NodeServices.layer), Effect.runPromise)

export const tokenIn = (root: string): string => fs.readFileSync(path.join(root, ".siprig/mcp-token"), "utf8").trim()

/** The site over the workspace at `root` until `stop`, and a client of its `/mcp`. */
export const served = (root: string, members: Members = {}) =>
  Effect.gen(function*() {
    const scope = yield* Scope.make()
    yield* Effect.addFinalizer(() => Scope.close(scope, Exit.void))
    const context = yield* Layer.buildWithScope(site({ ...values(), workspace: layoutOf(root) }, members), scope)
    const post = (body: unknown, headers: Readonly<Record<string, string>> = {}) =>
      Effect.gen(function*() {
        const request = HttpClientRequest.post("/mcp").pipe(
          HttpClientRequest.setHeaders({ accept: "application/json, text/event-stream", ...headers }),
          HttpClientRequest.bodyJsonUnsafe(body)
        )
        const response = yield* HttpClient.execute(request)
        return { status: response.status, headers: response.headers, text: yield* response.text }
      }).pipe(Effect.scoped, Effect.provide(context))
    const statusOf = (page: string) =>
      HttpClient.get(page).pipe(Effect.map(({ status }) => status), Effect.scoped, Effect.provide(context))
    return { post, statusOf, stop: Scope.close(scope, Exit.void) }
  })

export const INITIALIZE = {
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "0" } }
}

interface ToolResult {
  readonly isError?: boolean
  readonly content: ReadonlyArray<{ readonly text: string }>
}

export const sessionIn = (answer: string): string => /session (s-[0-9a-z]+)/.exec(answer)?.[1] ?? answer

const goingOnIn = (answer: string): string | undefined => /^Running (r\d+) /.exec(answer)?.[1]

/** An answer that came before the code of its call was known to run. */
const isLate = (answer: string): boolean => /^error Session(Opening|Blocked):/.test(answer)

/** An initialised client of the site over `root`, with the headers each of its requests carries. */
export const client = (root: string, members?: Members) =>
  Effect.gen(function*() {
    const { post, stop } = yield* served(root, members)
    const authorization = `Bearer ${tokenIn(root)}`
    const { headers } = yield* post(INITIALIZE, { authorization })
    const carried = { authorization, "mcp-session-id": headers["mcp-session-id"]!, "mcp-protocol-version": "2025-06-18" }
    const request = (method: string, params: unknown) =>
      Effect.map(post({ jsonrpc: "2.0", id: 2, method, params }, carried), ({ text }) => (JSON.parse(text) as { readonly result: unknown }).result)
    /** The text of a tool's answer; an error's after "error ". */
    const call = (name: string, args: unknown) =>
      Effect.map(request("tools/call", { name, arguments: args }), (result) => {
        const { content, isError } = result as ToolResult
        return `${isError === true ? "error " : ""}${content.map(({ text }) => text).join("\n")}`
      })
    /** The answer of a call that ends, however slow the box: one that outlasts its wait is waited for, then made again in its session. */
    const ended = (name: string, args: Readonly<Record<string, unknown>>) =>
      Effect.gen(function*() {
        let answer = yield* call(name, args)
        while (goingOnIn(answer) !== undefined || isLate(answer)) {
          const session = sessionIn(answer)
          if (!isLate(answer)) yield* call("run_code", { session, code: `yield* wait("${goingOnIn(answer)}")` })
          answer = yield* call(name, { ...args, session })
        }
        return answer
      })
    /** The answer of a call that never ends, and the id it goes on under: one answered before it ran is made again. */
    const begun = (name: string, args: Readonly<Record<string, unknown>>) =>
      Effect.gen(function*() {
        let answer = yield* call(name, args)
        while (isLate(answer)) answer = yield* call(name, args)
        return { answer, id: goingOnIn(answer) }
      })
    return { post, request, call, ended, begun, carried, stop }
  })
