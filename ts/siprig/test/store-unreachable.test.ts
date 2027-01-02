/**
 * A command whose store cannot be opened says so in one line that names the
 * address it tried and where that address is stated, never the password the
 * url carries: exit 2 where nothing answers there, and, in the server's own
 * words, exit 1 where a server answers and refuses.
 */
import * as TestServer from "@sip/store/test-server"
import { spawnSync } from "node:child_process"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { expect, it } from "vitest"
import { KIT_DIR, tree } from "./kit-harness.ts"

const PACKAGE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")

/** `siprig-compare run1 run2` under `stated` alone of the store's variables: its exit status and its lines on stderr. */
const compare = (stated: NodeJS.ProcessEnv) => {
  const env: NodeJS.ProcessEnv = { ...process.env, NODE_NO_WARNINGS: "1", SIPRIG_PACK: path.join(KIT_DIR, "test/minimal-pack") }
  for (const name of ["DATABASE_URL", "PGHOST", "PGPORT", "PGDATABASE", "SIPRIG_WORKSPACE"]) delete env[name]
  const out = spawnSync(path.join(PACKAGE, "node_modules/.bin/tsx"), [path.join(PACKAGE, "src/compare-cli.ts"), "run1", "run2"], {
    cwd: PACKAGE,
    encoding: "utf8",
    env: { ...env, ...stated }
  })
  return { status: out.status, said: out.stderr.trim().split("\n") }
}


it("names the address an exported url states, without its password, exit 2, where nothing answers", () => {
  expect(compare({ DATABASE_URL: `postgresql://someone:secret@127.0.0.1:1/calls` })).toEqual({
    status: 2,
    said: ["the store does not answer (ECONNREFUSED): database calls at 127.0.0.1 port 1; the address is set by DATABASE_URL"]
  })
})

it("names the workspace's file where that states the address", () => {
  const workspace = tree({ "rig.toml": `[database]\nurl = "postgresql:///calls?host=/nonexistent/sockets&port=5499"\n` })
  expect(compare({ SIPRIG_WORKSPACE: workspace })).toEqual({
    status: 2,
    said: [
      "the store does not answer (ENOENT): database calls at /nonexistent/sockets port 5499; " +
      `the address is set by [database] url of ${path.join(workspace, "rig.toml")}`
    ]
  })
})

it.skipIf(!TestServer.served)("keeps the words of a server that answers and refuses, exit 1", () => {
  const database = `siprig_no_such_store_${process.pid}`
  const { said, status } = compare({ DATABASE_URL: TestServer.urlFor(database) })
  expect({ status, lines: said.length }, said.join("\n")).toEqual({ status: 1, lines: 1 })
  expect(said[0]).toContain(`database "${database}" does not exist`)
  expect(said[0]).toContain("the address is set by DATABASE_URL")
})
