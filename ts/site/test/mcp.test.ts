/**
 * The MCP server as an agent's client meets it, over HTTP: its token, its
 * three tools, and its sessions, which are real processes that outlive the
 * site.
 */
import { NodeServices } from "@effect/platform-node"
import { SessionClient } from "@sip/session"
import { Layout } from "@sip/workspace"
import { Effect, Exit, Layer, Scope } from "effect"
import { HttpClient, HttpClientRequest } from "effect/unstable/http"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { expect, it } from "vitest"
import { PACK, values } from "./fixture-pack.ts"
import { type Members, site } from "./server.ts"

const layoutOf = (root: string): Layout.Base =>
  Layout.layoutOf({ ...PACK.lab.workspace, configFile: "rig.toml", directories: {} }, root)

/** Runs `test` in a new workspace whose file holds `config`; every session left there is killed. */
const inWorkspace = <A, E>(config: string, test: (root: string) => Effect.Effect<A, E, Scope.Scope>): Promise<A> =>
  Effect.gen(function*() {
    const root = yield* Effect.acquireRelease(
      Effect.sync(() => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "mcp-")))),
      (dir) =>
        Effect.gen(function*() {
          for (const { pid } of yield* SessionClient.running(path.join(dir, "runs"))) process.kill(pid, "SIGKILL")
          fs.rmSync(dir, { recursive: true, force: true })
        })
    )
    fs.writeFileSync(path.join(root, "rig.toml"), config)
    return yield* test(root)
  }).pipe(Effect.scoped, Effect.provide(NodeServices.layer), Effect.runPromise)

const tokenIn = (root: string): string => fs.readFileSync(path.join(root, ".siprig/mcp-token"), "utf8").trim()

/** The site over the workspace at `root` until `stop`, and a client of its `/mcp`. */
const served = (root: string, members: Members = {}) =>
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
    return { post, stop: Scope.close(scope, Exit.void) }
  })

const INITIALIZE = {
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "0" } }
}

interface ToolResult {
  readonly isError?: boolean
  readonly content: ReadonlyArray<{ readonly text: string }>
}

/** An initialised client of the site over `root`, with the headers each of its requests carries. */
const client = (root: string, members?: Members) =>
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
    return { post, request, call, carried, stop }
  })

it.each([
  ["lane_idle = \"soon\"", /rig\.toml: mcp\.lane_idle: .*90s, 45m, 4h or 1d/],
  ["token = \"x\"", /rig\.toml: mcp\.token: not a key/]
])("does not start over an [mcp] table that states %s", (line, refusal) =>
  inWorkspace(`[mcp]\n${line}\n`, (root) =>
    Effect.gen(function*() {
      expect(String(yield* Effect.flip(served(root)))).toMatch(refusal)
    })
  ))

const sessionIn = (answer: string): string => /session (s-[0-9a-z]+)/.exec(answer)?.[1] ?? answer

it("has no /mcp without an [mcp] table, and makes no token", () =>
  inWorkspace("", (root) =>
    Effect.gen(function*() {
      const { post } = yield* served(root)
      expect((yield* post(INITIALIZE)).status).toBe(404)
      expect(fs.readdirSync(root)).toEqual(["rig.toml"])
    })
  ))

it("answers a request that carries its token, which its owner alone reads, and from no other origin", () =>
  inWorkspace("[mcp]\n", (root) =>
    Effect.gen(function*() {
      const { post } = yield* served(root)
      const token = tokenIn(root)
      expect(Buffer.from(token, "base64url")).toHaveLength(32)
      expect(fs.statSync(path.join(root, ".siprig/mcp-token")).mode & 0o777).toBe(0o600)
      expect(fs.readFileSync(path.join(root, ".gitignore"), "utf8")).toBe("/.siprig/mcp-token\n")
      const none = yield* post(INITIALIZE)
      expect([none.status, none.text]).toEqual([401, expect.stringContaining(path.join(root, ".siprig/mcp-token"))])
      expect(none.text).not.toContain(token)
      expect((yield* post(INITIALIZE, { authorization: `Bearer ${token}x` })).status).toBe(401)
      const authorization = `Bearer ${token}`
      expect((yield* post(INITIALIZE, { authorization, origin: "http://elsewhere.example" })).status).toBe(403)
      expect((yield* post(INITIALIZE, { authorization })).status).toBe(200)
    })
  ))

it("runs code in a session that keeps its variables, over a restart of the site, until it is stopped", () =>
  inWorkspace("[mcp]\nlane_idle = \"45m\"\nsession_idle = \"1d\"\n", (root) =>
    Effect.gen(function*() {
      const before = yield* client(root)
      const { tools } = (yield* before.request("tools/list", {})) as { readonly tools: ReadonlyArray<{ readonly name: string }> }
      expect(tools.map(({ name }) => name)).toEqual(["run_code", "stop", "bash"])
      const first = yield* before.call("run_code", { code: "print(\"kept\")\nconst rows = [1, 2]\nrows.length" })
      const session = sessionIn(first)
      expect(first).toBe(`Done (session ${session}, set rows)\nprinted:\nkept\nvalue:\n2`)
      expect(fs.readFileSync(path.join(root, "runs/mcp", session, "cmd"), "utf8")).toMatch(/"idle":86400000,"options":\{"laneIdle":"2700000 millis"\}/)
      const running = yield* before.call("run_code", { session, code: "yield* Effect.never", wait: 0 })
      expect(running).toMatch(/^Running r2 since .*\nIt goes on\./)
      yield* before.stop

      const after = yield* client(root)
      expect((yield* after.post(INITIALIZE, before.carried)).status).toBe(404)
      expect(yield* after.call("run_code", { session, code: "rows.lenght" })).toBe(
        `Rejected, nothing ran (session ${session})\n1:6 Property 'lenght' does not exist on type 'number[]'. Did you mean 'length'?`
      )
      expect(yield* after.call("run_code", { session, code: "rows.map((row) => row * 2)" })).toBe(`Done (session ${session})\nvalue:\n[ 2, 4 ]`)
      expect(yield* after.call("stop", { target: "r2", session })).toBe(`r2 is stopped (session ${session})`)
      expect(yield* after.call("stop", { target: session })).toBe(`${session} is closed (session ${session})`)
      expect(yield* after.call("run_code", { session, code: "rows" })).toMatch(/^error SessionEnded: .*\nnext: Open a new session/)
    })
  ))

it("runs a shell command in the workspace, past its wait too, in one session for all", () =>
  inWorkspace("[mcp]\n", (root) =>
    Effect.gen(function*() {
      const { call } = yield* client(root)
      const answers = yield* Effect.all([call("bash", { command: "ls; exit 3" }), call("bash", { command: "pwd" })], { concurrency: "unbounded" })
      expect(answers).toEqual([
        "Done, exit 3 (session s-bash)\nrig.toml\nruns",
        `Done, exit 0 (session s-bash)\n${root}`
      ])
      const going = yield* call("bash", { command: "echo begun; exec sleep 3600", wait: 0 })
      const id = /^Running (r\d+) /.exec(going)?.[1]
      expect(id, going).toBeDefined()
      const read = call("run_code", { session: "s-bash", code: `output("${id}")` })
      while (!(yield* read).includes("begun")) yield* Effect.sleep("20 millis")
      expect(yield* call("stop", { target: id, session: "s-bash" })).toBe(`${id} is stopped (session s-bash)`)
      expect(yield* call("run_code", { session: "s-bash", code: `calls().find((call) => call.id === "${id}")?.state` })).toContain("stopped")
    })
  ))

it("tells what it cannot do as a result that says what to do next", () =>
  inWorkspace("[mcp]\n", (root) =>
    Effect.gen(function*() {
      const { call } = yield* client(root, { jobs: { show: () => Effect.succeed(null) } })
      expect(yield* call("stop", { target: "job:7" })).toBe("error NotStopped: there is no job 7\nnext: The site's /jobs page lists the jobs.")
      expect(yield* call("run_code", { session: "s-none", code: "1" })).toMatch(/^error SessionUnknown: there is no session s-none\nnext: /)
      expect(yield* call("run_code", {})).toMatch(/^error .*code/s)
      expect(yield* call("stop", { target: "r1" })).toMatch(/^error NotStopped: r1 is a call of a session\nnext: /)
      expect(yield* call("stop", { target: "lane:reference" })).toMatch(/^error NotStopped: no session holds the lane reference\n/)
    })
  ))
