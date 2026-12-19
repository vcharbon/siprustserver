/**
 * The stated-lines migration as a branch of the store numbered it 24, before
 * it took number 27 (`migrations.ts` `RENUMBERED`): the body a store that ran
 * it under that key holds, kept as it ran there, and the record of every
 * migration that store ran.
 */
import * as Effect from "effect/Effect"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import * as Migrations from "../src/migrations.js"

/** The key the migration was recorded under there. */
export const EARLIER_KEY = "24_stated_lines"

/** The migration's body under {@link EARLIER_KEY}: the column with no `IF NOT EXISTS`, the view before `not-checked`. */
export const earlierStatedLines = Effect.gen(function*() {
  const sql = yield* SqlClient
  yield* sql`
    ALTER TABLE verifications ADD COLUMN stated boolean NOT NULL DEFAULT false
      CHECK (NOT stated OR answer = 'fail')
  `
  yield* sql`
    CREATE OR REPLACE VIEW cell_statuses AS
    SELECT run_id, case_id,
           CASE
             WHEN bool_or(answer = 'fail') FILTER (WHERE deciding) THEN
               CASE WHEN bool_or(answer = 'pending') FILTER (WHERE deciding) THEN 'fail, still verifying' ELSE 'fail' END
             WHEN bool_or(answer = 'pending') FILTER (WHERE deciding) THEN 'ok so far'
             WHEN bool_or(answer = 'not-checkable') FILTER (WHERE deciding) THEN 'unverified'
             WHEN bool_and(NOT deciding) THEN 'unverified'
             WHEN bool_or(stated) THEN 'pass, with stated differences'
             ELSE 'pass'
           END AS status
    FROM (SELECT run_id, case_id, answer, stated, NOT informative AND NOT waived AND NOT stated AS deciding
          FROM verifications WHERE scope = 'cell') lines
    GROUP BY run_id, case_id
  `
})

/** The migrations that branch's store ran: those numbered 23 or less here, then {@link EARLIER_KEY}. */
export const earlierRecord: Record<string, Effect.Effect<void, unknown, SqlClient>> = Object.fromEntries([
  ...Object.entries(Migrations.record).filter(([key]) => Number(key.split("_")[0]) <= 23),
  [EARLIER_KEY, earlierStatedLines]
])
