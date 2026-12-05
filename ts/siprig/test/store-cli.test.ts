/**
 * `siprig-store migrate` migrates the store the workspace names: with no
 * `DATABASE_URL` exported, the one `rig.toml` states as `[database] url`, a
 * server other than the container's own. With no workspace it migrates the
 * store `DATABASE_URL` names, and refuses, exit 2, where neither names one.
 * The two migrations are DB-bound: each creates and drops its own database
 * on the test server (`@sip/store/test-server`).
 */
import * as TestServer from "@sip/store/test-server"
import { spawnSync } from "node:child_process"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { tree } from "./kit-harness.ts"

const PACKAGE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const TSX = path.join(PACKAGE, "node_modules/.bin/tsx")
const DATABASE = `siprig_store_cli_${process.pid}`
const UNNAMED = `siprig_store_cli_unnamed_${process.pid}`

const drop = async () => {
  await TestServer.on("postgres", TestServer.dropDatabase(DATABASE))
  await TestServer.on("postgres", TestServer.dropDatabase(UNNAMED))
}

/** `siprig-store migrate` under `stated` alone of the store's variables: its exit status, its stdout and its stderr. */
const migrate = (stated: NodeJS.ProcessEnv) => {
  const env: NodeJS.ProcessEnv = { ...process.env }
  for (const name of ["DATABASE_URL", "PGHOST", "PGPORT", "PGDATABASE", "SIPRIG_WORKSPACE"]) delete env[name]
  const out = spawnSync(TSX, [path.join(PACKAGE, "src/store-cli.ts"), "migrate"], { cwd: PACKAGE, encoding: "utf8", env: { ...env, ...stated } })
  return { status: out.status, stdout: out.stdout, stderr: out.stderr }
}

describe.skipIf(!TestServer.served)("siprig-store migrate", () => {
  beforeAll(drop)
  afterAll(drop)

  it("creates and migrates the database rig.toml's [database] url names, no DATABASE_URL exported", () => {
    const workspace = tree({ "rig.toml": `[database]\nurl = "${TestServer.urlFor(DATABASE)}"\n` })
    const out = migrate({ SIPRIG_WORKSPACE: workspace })
    expect({ status: out.status, created: out.stdout.includes(`[store] created database ${DATABASE}`) }, out.stderr)
      .toEqual({ status: 0, created: true })
  })

  it("creates and migrates the database DATABASE_URL names with no workspace named", () => {
    const out = migrate({ DATABASE_URL: TestServer.urlFor(UNNAMED) })
    expect({ status: out.status, created: out.stdout.includes(`[store] created database ${UNNAMED}`) }, out.stderr)
      .toEqual({ status: 0, created: true })
  })
})

describe("siprig-store migrate with no store named", () => {
  it("refuses, exit 2, naming both variables, where neither DATABASE_URL nor a workspace names a store", () => {
    const out = migrate({})
    expect({ status: out.status, said: out.stderr.split("\n").find((line) => line.startsWith("[store]")) }).toEqual({
      status: 2,
      said: "[store] neither DATABASE_URL nor SIPRIG_WORKSPACE names a store to migrate"
    })
  })
})
