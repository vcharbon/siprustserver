/**
 * Every foreign key of a migrated store has its referencing columns lead a
 * non-partial index, so a parent's cascade finds its children by index rather
 * than scanning the child table once per deleted row. The suite builds and
 * drops its own database.
 */
import * as Effect from "effect/Effect"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import * as Server from "./server.js"

const SCRATCH = await Server.scratch("store_foreign_key_indexes_test")

const served = Server.served

beforeAll(async () => {
  if (!served) return
  await Server.fresh(SCRATCH)
  await Server.on(SCRATCH, Server.migrated)
})

afterAll(async () => {
  if (served) await Server.drop(SCRATCH)
})

/** `child (columns) -> parent` of each foreign key whose columns lead no valid, non-partial index as key columns. */
const unindexed = Effect.gen(function*() {
  const sql = yield* SqlClient
  const rows = yield* sql<{ readonly key: string }>`
    SELECT c.conrelid::regclass::text || ' (' ||
           (SELECT string_agg(a.attname, ', ' ORDER BY k.ord)
              FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord)
              JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum) ||
           ') -> ' || c.confrelid::regclass::text AS key
      FROM pg_constraint c
     WHERE c.contype = 'f'
       AND NOT EXISTS (
         SELECT 1 FROM pg_index i
          WHERE i.indrelid = c.conrelid
            AND i.indpred IS NULL
            AND i.indisvalid
            AND i.indnkeyatts >= cardinality(c.conkey)
            AND (i.indkey::int2[])[0:cardinality(c.conkey) - 1] @> c.conkey
            AND (i.indkey::int2[])[0:cardinality(c.conkey) - 1] <@ c.conkey)
     ORDER BY key
  `
  return rows.map((row) => row.key)
})

describe.skipIf(!served)("foreign key indexes", () => {
  it("every foreign key's referencing columns lead a non-partial index", async () => {
    expect(await Server.on(SCRATCH, unindexed)).toEqual([])
  })
})
