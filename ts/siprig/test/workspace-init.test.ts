/** What the init of a workspace leaves out of its git (`@sip/workspace` `init.ts`), and the MCP server it turns on. */
import { NodeServices } from "@effect/platform-node"
import { Init, McpSettings } from "@sip/workspace"
import * as Effect from "effect/Effect"
import { execFileSync } from "node:child_process"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { expect, it } from "vitest"
import { layoutOf, PACK } from "../src/base-workspace.ts"

const prepared = (root: string) =>
  Effect.runPromise(Init.prepare(PACK, { template: "", placed: {} }, root, 0).pipe(Effect.provide(NodeServices.layer)))

const PACKAGE = path.resolve(import.meta.dirname, "..")

/** `siprig-workspace init <root> --mcp`; its lines. */
const initMcp = (root: string): string =>
  execFileSync(path.join(PACKAGE, "node_modules/.bin/tsx"), [path.join(PACKAGE, "src/workspace-cli.ts"), "init", root, "--mcp"], { encoding: "utf8" })

const servesMcp = async (root: string): Promise<boolean> =>
  (await Effect.runPromise(McpSettings.of(layoutOf(root)).pipe(Effect.provide(NodeServices.layer)))) !== undefined

it.each([
  { held: undefined, kept: "" },
  { held: "/mine/", kept: "/mine/\n" },
  { held: "/mine/\r\nruns\r\n", kept: "/mine/\r\nruns\r\n" }
])("keeps what a run and the store write, and the MCP token, out of a commit of everything, beside an own list $held", async ({ held, kept }) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "workspace-init-"))
  try {
    const list = path.join(root, ".gitignore")
    if (held !== undefined) fs.writeFileSync(list, held)
    expect((await prepared(root)).ignore).toBe(list)
    const written = fs.readFileSync(list, "utf8")
    expect(written.slice(0, kept.length)).toBe(kept)
    expect(written.split(/\r?\n/).filter((line) => line.includes("runs"))).toHaveLength(1)
    for (const file of ["runs/1/verdict.json", "pgdata/base", "pgdata.pg16-20260101T000000Z/base", "mine/own", "logs/site.log", ".siprig/mcp-token", "cases/mine.ts", "lanes/lab.toml"]) {
      fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true })
      fs.writeFileSync(path.join(root, file), "")
    }
    const git = (...args: ReadonlyArray<string>) => execFileSync("git", ["-C", root, ...args], { encoding: "utf8" })
    git("init", "-q")
    git("add", "-A")
    const mine = held === undefined ? ["mine/own"] : []
    expect(git("ls-files").trim().split("\n")).toEqual([".gitignore", "cases/mine.ts", "lanes/lab.toml", ...mine, "rig.toml"])

    expect((await prepared(root)).ignore).toBeUndefined()
    expect(fs.readFileSync(list, "utf8")).toBe(written)
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
})

it("leaves a directory the list takes back to its owner", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "workspace-init-"))
  try {
    fs.writeFileSync(path.join(root, ".gitignore"), "!/pcaps/\n")
    await prepared(root)
    expect(fs.readFileSync(path.join(root, ".gitignore"), "utf8")).not.toMatch(/^\/pcaps\/$/m)
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
})

it("keeps what an own list takes back from inside a directory, and what it leaves out there", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "workspace-init-"))
  try {
    fs.writeFileSync(path.join(root, ".gitignore"), "/pcaps/*\n!/pcaps/golden/\n/runs/*\n!/runs/.gitkeep\n")
    await prepared(root)
    for (const file of ["pcaps/golden/one.pcap", "pcaps/big.pcap", "runs/.gitkeep", "runs/1/verdict.json", "logs/site.log"]) {
      fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true })
      fs.writeFileSync(path.join(root, file), "")
    }
    const git = (...args: ReadonlyArray<string>) => execFileSync("git", ["-C", root, ...args], { encoding: "utf8" })
    git("init", "-q")
    git("add", "-A")
    expect(git("ls-files").trim().split("\n")).toEqual([".gitignore", "pcaps/golden/one.pcap", "rig.toml", "runs/.gitkeep"])
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
})

it("turns the MCP server on in the rig.toml it writes, and says of one it finds which line does", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "workspace-init-"))
  const config = path.join(root, "rig.toml")
  try {
    initMcp(root)
    expect(await servesMcp(root)).toBe(true)
    expect(initMcp(root)).toContain(`${config}: its [mcp] table already serves /mcp`)
    fs.writeFileSync(config, "[site]\nport = 5600\n")
    expect(initMcp(root)).toContain(`${config}: it serves no /mcp. Add the line \`[mcp]\``)
    expect(fs.readFileSync(config, "utf8")).toBe("[site]\nport = 5600\n")
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
})
