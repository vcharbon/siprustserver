/**
 * The MCP server as an agent's client meets it, over HTTP: its token, its
 * three tools, and its sessions, which are real processes that outlive the
 * site.
 */
import { Effect } from "effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { expect, it } from "vitest"
import { McpText } from "../src/mcp-text.ts"
import { client, INITIALIZE, inWorkspace, served, sessionIn, tokenIn } from "./mcp-client.ts"

/** A tool as a client is told of it. */
interface ServedTool {
  readonly name: string
  readonly inputSchema: { readonly properties: Readonly<Record<string, { readonly description?: string }>> }
}

it("says that it waited the most a call may, where more was asked", () => {
  const running = { _tag: "Running", session: "s-1", id: "r2", since: "2027-01-01T00:00:00.000Z", printed: "" } as const
  expect(McpText.answerText(running, "http://127.0.0.1", 600)).toContain("this call waited 50 s, the most one may")
  expect(McpText.answerText(running, "http://127.0.0.1", 50)).not.toContain("the most one may")
})

it("has no /mcp without an [mcp] table, and makes no token", () =>
  inWorkspace("", (root) =>
    Effect.gen(function*() {
      const { post } = yield* served(root)
      expect((yield* post(INITIALIZE)).status).toBe(404)
      expect(fs.readdirSync(root)).toEqual(["rig.toml"])
    })
  ))

it("answers a request that carries its token, which its owner alone reads, and from no other origin; the site's pages need none", () =>
  inWorkspace("[mcp]\n", (root) =>
    Effect.gen(function*() {
      const { post, statusOf } = yield* served(root)
      expect(yield* statusOf("/api/config")).toBe(200)
      const token = tokenIn(root)
      expect(Buffer.from(token, "base64url")).toHaveLength(32)
      expect(fs.statSync(path.join(root, ".siprig/mcp-token")).mode & 0o777).toBe(0o600)
      expect(fs.readFileSync(path.join(root, ".gitignore"), "utf8")).toBe("/.siprig/mcp-token\n")
      const none = yield* post(INITIALIZE)
      expect([none.status, none.text]).toEqual([401, expect.stringContaining(path.join(root, ".siprig/mcp-token"))])
      expect(none.text).not.toContain(token)
      expect(none.text).toContain("as it was when the site started")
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
      const { tools } = (yield* before.request("tools/list", {})) as { readonly tools: ReadonlyArray<ServedTool> }
      expect(tools.map(({ name }) => name)).toEqual(["run_code", "stop", "bash"])
      const undescribed = tools.flatMap(({ inputSchema, name }) =>
        Object.entries(inputSchema.properties).flatMap(([field, { description }]) => (description === undefined ? [`${name}.${field}`] : [])))
      expect(undescribed).toEqual([])
      expect(tools[0]!.inputSchema.properties["wait"]).toEqual({ type: "number", description: expect.stringMatching(/45 by default, 50 at most/) })
      const first = yield* before.ended("run_code", { code: "print(\"kept\")\nconst rows = [1, 2]\nrows.length" })
      const session = sessionIn(first)
      expect(first).toBe(`Done (session ${session}, set rows)\nprinted:\nkept\nvalue:\n2`)
      expect(fs.readFileSync(path.join(root, "runs/mcp", session, "cmd"), "utf8")).toMatch(/"idle":86400000,"options":\{"laneIdle":"2700000 millis"\}/)
      expect(yield* before.ended("run_code", { session, code: "help(\"wait\")\n1" })).toContain("value:\n1\nnot shown: help(\"wait\")")
      const running = yield* before.begun("run_code", { session, code: "yield* Effect.never", wait: 0 })
      expect(running.answer).toMatch(/^Running r\d+ since .*\nIt goes on\./)
      yield* before.stop

      const after = yield* client(root)
      expect((yield* after.post(INITIALIZE, before.carried)).status).toBe(404)
      expect(yield* after.ended("run_code", { session, code: "rows.lenght" })).toBe(
        `Rejected, nothing ran (session ${session})\n1:6 Property 'lenght' does not exist on type 'number[]'. Did you mean 'length'?`
      )
      expect(yield* after.ended("run_code", { session, code: "rows.map((row) => row * 2)" })).toBe(`Done (session ${session})\nvalue:\n[ 2, 4 ]`)
      expect(yield* after.call("stop", { target: running.id, session })).toBe(`${running.id} is stopped (session ${session})`)
      expect(yield* after.call("stop", { target: session })).toBe(`${session} is closed (session ${session})`)
      expect(yield* after.call("run_code", { session, code: "rows" })).toMatch(/^error SessionEnded: .*\nnext: Open a new session/)
    })
  ))

it("runs a shell command in the workspace, past its wait too, in one session for all", () =>
  inWorkspace("[mcp]\n", (root) =>
    Effect.gen(function*() {
      const { begun, call, ended } = yield* client(root)
      const answers = yield* Effect.all([ended("bash", { command: "ls; exit 3" }), ended("bash", { command: "pwd" })], { concurrency: "unbounded" })
      expect(answers).toEqual([
        "Done, exit 3 (session s-bash)\nrig.toml\nruns",
        `Done, exit 0 (session s-bash)\n${root}`
      ])
      const { answer, id } = yield* begun("bash", { command: "echo begun; exec sleep 3600", wait: 0 })
      expect(id, answer).toBeDefined()
      const read = call("run_code", { session: "s-bash", code: `output("${id}")` })
      while (!(yield* read).includes("begun")) yield* Effect.sleep("20 millis")
      expect(yield* call("stop", { target: id, session: "s-bash" })).toBe(`${id} is stopped (session s-bash)`)
      expect(yield* ended("run_code", { session: "s-bash", code: `calls().find((call) => call.id === "${id}")?.state` })).toContain("stopped")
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
      expect(yield* call("stop", { target: "nothing" })).toMatch(/^error NotStopped: there is no nothing to stop\nnext: A target is `r12`/)
      expect(yield* call("stop", { target: "lane:reference" })).toMatch(/^error NotStopped: no session holds the lane reference\n/)
    })
  ))

/** A module whose `keep` holds a lane. */
const KEEPER = fileURLToPath(new URL("../../session/test/fixtures/keeper.ts", import.meta.url))

it("stops a lane in the session that holds it, whichever it is", () =>
  inWorkspace("[mcp]\n", (root) =>
    Effect.gen(function*() {
      const { call, ended } = yield* client(root, { sessionModules: [KEEPER] })
      const session = sessionIn(yield* ended("run_code", { code: "yield* keep(\"reference\")" }))
      expect(yield* call("stop", { target: "lane:reference" })).toBe(`reference is given to nobody (session ${session})`)
      expect(yield* call("stop", { target: "lane:reference" })).toMatch(/^error NotStopped: no session holds the lane reference\n/)
    })
  ))
