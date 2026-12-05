/**
 * `siprig-store migrate` migrates the store the workspace names: with no
 * `DATABASE_URL` exported, the one `rig.toml` states as `[database] url`, a
 * server other than the container's own. With no workspace it migrates the
 * store `DATABASE_URL` names, and refuses, exit 2, where neither names one;
 * one holding data with a migration pending it refuses, exit 1, saying why and
 * how to name a workspace for its dump, its tables and record untouched. A
 * migrated store stating no current population is given `SIPRIG_ENV`'s (else
 * `siprig`) on every branch; one it states is kept.
 * The migrations are DB-bound: each creates and drops its own database on the
 * test server (`@sip/store/test-server`).
 */
import { TABLE } from "@sip/store/migrations"
import * as TestServer from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import { spawnSync } from "node:child_process"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { tree } from "./kit-harness.ts"

const PACKAGE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const TSX = path.join(PACKAGE, "node_modules/.bin/tsx")
const DATABASE = `siprig_store_cli_${process.pid}`
const UNNAMED = `siprig_store_cli_unnamed_${process.pid}`

const UNDUMPED = `siprig_store_cli_undumped_${process.pid}`
const POPULATED = `siprig_store_cli_populated_${process.pid}`

const drop = async () => {
  for (const database of [DATABASE, UNNAMED, UNDUMPED, POPULATED]) await TestServer.on("postgres", TestServer.dropDatabase(database))
}

/** The current population the store states, every row of it. */
const populationOf = Effect.gen(function*() {
  const sql = yield* SqlClient
  return yield* sql<{ readonly env: string; readonly branch: string | null }>`SELECT env, branch FROM current_population`
})

/** The store's current population replaced by `env` on branch `branch`. */
const stateCurrent = (env: string, branch: string) =>
  Effect.gen(function*() {
    const sql = yield* SqlClient
    yield* sql`DELETE FROM current_population`
    yield* sql`INSERT INTO current_population (env, branch) VALUES (${env}, ${branch})`
  })

/** The newest migration the store records struck from its record, so that it is pending again: its key, `<id>_<name>`. */
const unapplyNewest = Effect.gen(function*() {
  const sql = yield* SqlClient
  const [newest] = yield* sql<{ readonly migration_id: number; readonly name: string }>`
    DELETE FROM ${sql(TABLE)} WHERE migration_id = (SELECT max(migration_id) FROM ${sql(TABLE)}) RETURNING migration_id, name`
  return `${newest?.migration_id}_${newest?.name}`
})

/** The store's tables outside the system's schemas, and the migrations it records. */
const stateOf = Effect.gen(function*() {
  const sql = yield* SqlClient
  const tables = yield* sql<{ readonly name: string }>`
    SELECT table_schema || '.' || table_name AS name FROM information_schema.tables
    WHERE table_schema NOT IN ('pg_catalog', 'information_schema') ORDER BY 1`
  const recorded = yield* sql<{ readonly migration_id: number }>`SELECT migration_id FROM ${sql(TABLE)} ORDER BY 1`
  return { tables: tables.map((row) => row.name), recorded: recorded.map((row) => row.migration_id) }
})

/** `siprig-store migrate` under `stated` alone of the store's variables: its exit status, its stdout and its stderr. */
const migrate = (stated: NodeJS.ProcessEnv) => {
  const env: NodeJS.ProcessEnv = { ...process.env }
  for (const name of ["DATABASE_URL", "PGHOST", "PGPORT", "PGDATABASE", "SIPRIG_WORKSPACE", "SIPRIG_ENV"]) delete env[name]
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

  it("states the current population of the environment SIPRIG_ENV names, on every branch, where the store states none", async () => {
    const out = migrate({ DATABASE_URL: TestServer.urlFor(POPULATED), SIPRIG_ENV: "lab" })
    expect({ status: out.status, said: out.stdout.includes("[store] current population: env lab, every branch") }, out.stderr)
      .toEqual({ status: 0, said: true })
    expect(await TestServer.on(POPULATED, populationOf)).toEqual([{ env: "lab", branch: null }])
  })

  it("keeps the current population a store states, saying nothing of it", async () => {
    expect(migrate({ DATABASE_URL: TestServer.urlFor(POPULATED) }).status).toBe(0)
    await TestServer.on(POPULATED, stateCurrent("integration", "develop"))
    const out = migrate({ DATABASE_URL: TestServer.urlFor(POPULATED) })
    expect({ status: out.status, said: out.stdout.includes("current population") }, out.stderr).toEqual({ status: 0, said: false })
    expect(await TestServer.on(POPULATED, populationOf)).toEqual([{ env: "integration", branch: "develop" }])
  })

  it("states siprig as the environment where SIPRIG_ENV names none", async () => {
    await TestServer.on(POPULATED, Effect.flatMap(SqlClient, (sql) => sql`DELETE FROM current_population`))
    expect(migrate({ DATABASE_URL: TestServer.urlFor(POPULATED) }).status).toBe(0)
    expect(await TestServer.on(POPULATED, populationOf)).toEqual([{ env: "siprig", branch: null }])
  })

  it("refuses, exit 1, a store holding data with a migration pending where no workspace takes its dump, its tables untouched", async () => {
    expect(migrate({ DATABASE_URL: TestServer.urlFor(UNDUMPED) }).status).toBe(0)
    const last = await TestServer.on(UNDUMPED, unapplyNewest)
    const before = await TestServer.on(UNDUMPED, stateOf)
    const out = migrate({ DATABASE_URL: TestServer.urlFor(UNDUMPED) })
    expect({ status: out.status, said: out.stderr.split("\n").filter((line) => line.startsWith("[store]")) }).toEqual({
      status: 1,
      said: [
        `[store] ${UNDUMPED} holds data and its migration ${last} is pending: no migration runs before its dump, and no directory is named for it; nothing migrated`,
        "[store] a workspace's backups/ takes the dump: name one with SIPRIG_WORKSPACE"
      ]
    })
    expect(await TestServer.on(UNDUMPED, stateOf)).toEqual(before)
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
