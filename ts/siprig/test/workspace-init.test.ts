/** What the init of a workspace leaves out of its git (`@sip/workspace` `init.ts`). */
import { NodeServices } from "@effect/platform-node"
import * as Init from "@sip/workspace/init"
import * as Effect from "effect/Effect"
import { execFileSync } from "node:child_process"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { expect, it } from "vitest"
import { PACK } from "../src/base-workspace.ts"

const prepared = (root: string) =>
  Effect.runPromise(Init.prepare(PACK, { template: "", placed: {} }, root, 0).pipe(Effect.provide(NodeServices.layer)))

it("keeps what a run and the store write, and the MCP token, out of a commit of everything, and an own list as it stands", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "workspace-init-"))
  try {
    await prepared(root)
    for (const file of ["runs/1/verdict.json", "pgdata/base", "logs/site.log", ".siprig/mcp-token", "cases/mine.ts", "lanes/lab.toml"]) {
      fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true })
      fs.writeFileSync(path.join(root, file), "")
    }
    const git = (...args: ReadonlyArray<string>) => execFileSync("git", ["-C", root, ...args], { encoding: "utf8" })
    git("init", "-q")
    git("add", "-A")
    expect(git("ls-files").trim().split("\n")).toEqual([".gitignore", "cases/mine.ts", "lanes/lab.toml", "rig.toml"])

    fs.writeFileSync(path.join(root, ".gitignore"), "/mine/\n")
    expect((await prepared(root)).ignore).toBeUndefined()
    expect(fs.readFileSync(path.join(root, ".gitignore"), "utf8")).toBe("/mine/\n")
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
})
