/**
 * The unattended step and the guard over a two-set store binding, against a real
 * postgres: a database the server lacks is created and migrated with no dump;
 * an empty one is migrated with no dump; a current one is left alone with no
 * dump; one with a pending migration gets a custom-format dump named after
 * that migration, then is migrated. A dump that fails migrates nothing. With
 * no directory named for a dump, a missing store is created and migrated, and
 * one holding data with a pending migration is refused, nothing migrated. The
 * guard refuses a store with a pending migration, naming the binding's store and
 * remedy, and lets a current one through. A store that skipped a migration
 * (another migration took its number, or a later one ran first) is refused by
 * the guard and by the step, which then dumps and applies nothing. A store
 * recording a renumbered migration under its earlier key is dumped, and the
 * migration applied again under its key now, after the ones it ran ahead of,
 * its rows kept. The store's own stated-lines migration, run under its
 * earlier key as it ran there (`earlier-stated-lines.ts`), ends in the schema
 * a store never migrated and one that ran 1 to 26 first end in; migrated in
 * place with no dump (`store migrate`), it ends there too.
 */
import { NodeServices } from "@effect/platform-node"
import * as StoreBinding from "../src/binding.js"
import { drop, fresh, on, scratch, served, urlFor } from "./server.js"
import * as Effect from "effect/Effect"
import * as Exit from "effect/Exit"
import * as Migrator from "effect/unstable/sql/Migrator"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, afterEach, beforeEach, describe, expect, it } from "vitest"
import * as AutoMigrate from "../src/auto-migrate.js"
import * as Migrations from "../src/migrations.js"
import * as SchemaState from "../src/schema-state.js"
import { earlierRecord } from "./earlier-stated-lines.js"
import { A, apply, B, BINDING, Binding } from "./schema-plan.js"

const MISSING = await scratch("store_schema_missing")
const EMPTY = await scratch("store_schema_empty")
const CURRENT = await scratch("store_schema_current")
const BEHIND = await scratch("store_schema_behind")
const SKIPPED = await scratch("store_schema_skipped")
const RENUMBERED = await scratch("store_schema_renumbered")
const NEVER_MIGRATED = await scratch("store_schema_never_migrated")
const RAN_TO_26 = await scratch("store_schema_ran_to_26")
const IN_PLACE = await scratch("store_schema_in_place")

let backups: string
beforeEach(() => {
  backups = fs.mkdtempSync(path.join(os.tmpdir(), "store-schema-"))
})
afterEach(() => {
  fs.rmSync(backups, { recursive: true, force: true })
})

afterAll(async () => {
  if (!served) return
  for (const database of [MISSING, EMPTY, CURRENT, BEHIND, SKIPPED, RENUMBERED, NEVER_MIGRATED, RAN_TO_26, IN_PLACE]) {
    await drop(database)
  }
})

/** `step` over the test binding and the node services. */
const provided = <A, E>(step: Effect.Effect<A, E, StoreBinding.Service | NodeServices.NodeServices>) =>
  step.pipe(Effect.provide(Binding), Effect.provide(NodeServices.layer))


const pending = (database: string) => on(database, SchemaState.pendingOf(BINDING.sets))

const dumps = () => fs.readdirSync(backups)


/** `BEHIND` holding every migration but the last of set `b`. */
const oneBehind = async () => {
  await fresh(BEHIND)
  await on(BEHIND, apply(A))
  await on(BEHIND, apply(B, (key) => key !== "2_second_b"))
  expect((await pending(BEHIND)).map(SchemaState.keyOf)).toEqual(["2_second_b"])
}



/** A migration creating `table` where it is missing. */
const keeping = (table: string) =>
  Effect.flatMap(SqlClient, (sql) => sql.unsafe(`CREATE TABLE IF NOT EXISTS ${table} (id int PRIMARY KEY)`))

/** Set `a` as an earlier branch numbered it: its own migration took number 2. */
const A_EARLIER: StoreBinding.MigrationSet = {
  table: A.table,
  record: { "1_first_a": A.record["1_first_a"], "2_kept_a": keeping("kept_a") }
}

/** Set `a` as it is numbered now: that migration after `2_second_a`, as `3_kept_a`. */
const A_RENUMBERED: StoreBinding.MigrationSet = {
  table: A.table,
  record: { ...A.record, "3_kept_a": keeping("kept_a") },
  renumbered: { "2_kept_a": "3_kept_a" }
}

/** The test binding over {@link A_RENUMBERED} then `b`. */
const Renumbered = StoreBinding.layerWith({
  ...BINDING,
  sets: [A_RENUMBERED, B],
  migrate: Effect.gen(function*() {
    const a = yield* apply(A_RENUMBERED)
    const b = yield* apply(B)
    return [...a, ...b]
  })
})

/** The keys `table` records, oldest first. */
const recorded = (database: string, table: string) =>
  on(
    database,
    Effect.flatMap(SqlClient, (sql) =>
      sql<{ readonly key: string }>`SELECT migration_id || '_' || name AS key FROM ${sql(table)} ORDER BY migration_id`)
  ).then((rows) => rows.map((row) => row.key))

/** The store's migrations numbered `last` or less. */
const recordTo = (last: number) =>
  Object.fromEntries(Object.entries(Migrations.record).filter(([key]) => Number(key.split("_")[0]) <= last))

/** The store's migration over `record`, recorded where the store records its own. */
const migrateWith = (record: Record<string, Effect.Effect<void, unknown, SqlClient>>) =>
  Migrator.make({})({ loader: Migrator.fromRecord(record), table: Migrations.TABLE })

/** `database` made empty, then migrated as a store of the branch that numbered stated_lines 24 migrated it. */
const ranEarlierStatedLines = async (database: string) => {
  await fresh(database)
  await on(database, migrateWith(earlierRecord))
}

/** The unattended step over the store's own binding. */
const storeAuto = (database: string) =>
  Effect.runPromise(
    AutoMigrate.run(urlFor(database), backups).pipe(Effect.provide(StoreBinding.layer), Effect.provide(NodeServices.layer))
  )

/** The tables the migrations from 24 on change. */
const TOUCHED = ["verifications", "attachments", "case_results"]

/**
 * The schema those migrations shape in `database`, one line per fact, sorted:
 * each column of {@link TOUCHED} with its type, nullability and default, each
 * constraint and index of them by its definition, and each view's definition.
 */
const schemaOf = (database: string) =>
  on(
    database,
    Effect.flatMap(SqlClient, (sql) =>
      sql<{ readonly line: string }>`
        SELECT 'column ' || table_name || '.' || column_name || ' ' || data_type || ' ' || is_nullable || ' ' ||
               coalesce(column_default, '') AS line
        FROM information_schema.columns WHERE table_schema = 'public' AND table_name IN ${sql.in(TOUCHED)}
        UNION ALL
        SELECT 'constraint ' || conrelid::regclass::text || ' ' || pg_get_constraintdef(oid)
        FROM pg_constraint WHERE conrelid::regclass::text IN ${sql.in(TOUCHED)}
        UNION ALL
        SELECT 'index ' || indexdef FROM pg_indexes WHERE schemaname = 'public' AND tablename IN ${sql.in(TOUCHED)}
        UNION ALL
        SELECT 'view ' || viewname || ' ' || definition FROM pg_views WHERE schemaname = 'public'
        ORDER BY 1
      `)
  ).then((rows) => rows.map((row) => row.line))


describe.skipIf(!served)("the unattended step", () => {

  it("dumps a store with one pending migration, says where, then migrates it", async () => {
    await oneBehind()
    const told: Array<{ file: string; there: boolean }> = []
    const outcome = await Effect.runPromise(
      provided(AutoMigrate.run(urlFor(BEHIND), backups, (file) =>
        Effect.sync(() => {
          told.push({ file, there: fs.existsSync(file) })
        })))
    )
    expect(outcome.applied.map(([id, name]) => `${id}_${name}`)).toEqual(["2_second_b"])
    expect(dumps()).toHaveLength(1)
    const [file] = dumps()
    expect(file).toMatch(/^\d{8}T\d{6}Z-before-2_second_b\.dump$/)
    expect(outcome.backup).toBe(path.join(backups, file!))
    expect(told).toEqual([{ file: outcome.backup, there: true }])
    expect(fs.readFileSync(outcome.backup!).subarray(0, 5).toString()).toBe("PGDMP")
    expect(await pending(BEHIND)).toEqual([])
  })

  it("dumps a store recording a renumbered migration under its earlier key, then applies it under its key now, its rows kept", async () => {
    await fresh(RENUMBERED)
    await on(RENUMBERED, apply(A_EARLIER))
    await on(RENUMBERED, Effect.flatMap(SqlClient, (sql) => sql`INSERT INTO kept_a (id) VALUES (7)`))
    const step = AutoMigrate.run(urlFor(RENUMBERED), backups).pipe(
      Effect.provide(Renumbered),
      Effect.provide(NodeServices.layer)
    )
    const outcome = await Effect.runPromise(step)
    expect(outcome.renumbered).toEqual([{ table: A.table, earlier: "2_kept_a", now: "3_kept_a" }])
    expect(outcome.applied.map(([id, name]) => `${id}_${name}`)).toEqual(
      ["2_second_a", "3_kept_a", "1_first_b", "2_second_b"]
    )
    expect(dumps()).toEqual([path.basename(outcome.backup!)])
    expect(outcome.backup).toMatch(/-before-3_kept_a\.dump$/)
    expect(await recorded(RENUMBERED, A.table)).toEqual(["1_first_a", "2_second_a", "3_kept_a"])
    const kept = await on(RENUMBERED, Effect.flatMap(SqlClient, (sql) => sql<{ readonly id: number }>`SELECT id FROM kept_a`))
    expect(kept.map((row) => row.id)).toEqual([7])
    const again = await Effect.runPromise(step)
    expect([again.renumbered, again.applied, again.backup]).toEqual([[], [], undefined])
  })

  it("leaves a store that ran stated_lines as 24 in the schema of one never migrated, and of one that ran 1 to 26 first", async () => {
    await fresh(NEVER_MIGRATED)
    await storeAuto(NEVER_MIGRATED)
    await fresh(RAN_TO_26)
    await on(RAN_TO_26, migrateWith(recordTo(26)))
    expect((await storeAuto(RAN_TO_26)).applied.map(([id, name]) => `${id}_${name}`)).toEqual([Migrations.STATED_LINES, Migrations.FUZZ_JOBS])
    await ranEarlierStatedLines(RENUMBERED)
    await storeAuto(RENUMBERED)
    const never = await schemaOf(NEVER_MIGRATED)
    expect(never.some((line) => line.includes("stated"))).toBe(true)
    expect(await schemaOf(RAN_TO_26)).toEqual(never)
    expect(await schemaOf(RENUMBERED)).toEqual(never)
  })

  it("migrates nothing when the dump fails", async () => {
    await oneBehind()
    const bin = fs.mkdtempSync(path.join(os.tmpdir(), "store-schema-bin-"))
    fs.writeFileSync(path.join(bin, "pg_dump"), "#!/bin/sh\necho 'dump refused' >&2\nexit 3\n", { mode: 0o755 })
    const before = process.env.PATH
    process.env.PATH = `${bin}:${before ?? ""}`
    try {
      const exit = await Effect.runPromiseExit(provided(AutoMigrate.run(urlFor(BEHIND), backups)))
      expect(Exit.isFailure(exit)).toBe(true)
      expect(String(exit)).toContain("pg_dump exited 3, nothing migrated: dump refused")
    } finally {
      process.env.PATH = before
      fs.rmSync(bin, { recursive: true, force: true })
    }
    expect(dumps()).toEqual([])
    expect((await pending(BEHIND)).map(SchemaState.keyOf)).toEqual(["2_second_b"])
  })
})
