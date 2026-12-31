/**
 * One campaign run at a time on an environment, for as long as it uses it: a
 * session advisory lock in the run store, keyed by the pack's lock name and
 * the environment's name, on a connection reserved while it is held. Two runs
 * provisioning one environment would share its backend database, and a
 * recreate would drop the database under the other's calls, so the second
 * waits for the first, saying for whom: the holder names itself on its
 * connection (`application_name`).
 */
import { Locks } from "@sip/corpus"
import * as Clock from "effect/Clock"
import * as Console from "effect/Console"
import * as Effect from "effect/Effect"
import * as Schema from "effect/Schema"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import type { CampaignPack } from "./pack.js"

/** `by` holds the environment `env`. */
export class RunHeld extends Schema.TaggedError<RunHeld>()("CampaignRunner.RunHeld", { env: Schema.String, by: Schema.String }) {
  override get message(): string {
    return `${thingOf(this.env)}, held by ${this.by}: stop it, or run again once it ended`
  }
}

const thingOf = (env: string): string => `the environment ${env}`

const POLL_MS = 500

/** Who holds the lock of a key, off the server's own table: a bigint key's two halves are its lock's `classid` and `objid`. */
const HOLDER = `
  select a.application_name as name, a.pid
  from pg_locks l join pg_stat_activity a on a.pid = l.pid
  where l.locktype = 'advisory' and l.granted and l.objsubid = 1
    and l.database = (select oid from pg_database where datname = current_database())
    and ((l.classid::bigint << 32) | l.objid::bigint) = hashtext($1)::bigint`

/** How long a caller waits, told whom it waits for. */
export interface Waiting {
  readonly patience: Locks.Patience
  readonly watch?: Locks.Watch
}

/**
 * Holds `env`'s lock, named the pack's `lock` beside the environment, for the
 * enclosing scope, waiting as long as `waiting` states for the run that holds
 * it; fails {@link RunHeld} once that ran out. The wait is interruptible; a
 * lock once taken is given back with the scope.
 */
export const exclusively = ({ lock, verb }: Pick<CampaignPack, "lock" | "verb">, env: string, waiting: Waiting) =>
  Effect.gen(function*() {
    const sql = yield* SqlClient
    const connection = yield* sql.reserve
    const key = `${lock}:${env}`
    const ask = <Row>(statement: string, params: ReadonlyArray<unknown>) =>
      Effect.map(connection.execute(statement, params, undefined), (rows) => rows as ReadonlyArray<Row>)
    const before = (yield* ask<{ readonly name: string }>("select current_setting('application_name') as name", []))[0]?.name ?? ""
    const nameAs = (name: string) => ask("select set_config('application_name', $1, false)", [name])
    yield* Effect.acquireRelease(nameAs(`${verb}, pid ${process.pid}`), () => Effect.ignore(nameAs(before)))
    const attempt = Effect.uninterruptible(Effect.gen(function*() {
      const held = (yield* ask<{ readonly held: boolean }>("select pg_try_advisory_lock(hashtext($1)) as held", [key]))[0]?.held === true
      if (held) yield* Effect.addFinalizer(() => Effect.ignore(ask("select pg_advisory_unlock(hashtext($1))", [key])))
      return held
    }))
    const watch = waiting.watch ?? (() => Effect.void)
    const started = yield* Clock.currentTimeMillis
    let said: string | undefined
    while (!(yield* attempt)) {
      const holder = (yield* ask<{ readonly name: string; readonly pid: number }>(HOLDER, [key]))[0]
      const by = holder === undefined ? said ?? "another run" : holder.name === "" ? `database session ${holder.pid}` : holder.name
      if ((yield* Clock.currentTimeMillis) - started >= waiting.patience.waitMs) {
        yield* watch(undefined)
        return yield* new RunHeld({ env, by })
      }
      if (by !== said) {
        said = by
        yield* watch(`${thingOf(env)}, held by ${by}`)
        yield* Console.log(`[lock] waiting for ${thingOf(env)}, held by ${by}`)
      }
      yield* Effect.sleep(POLL_MS)
    }
    if (said !== undefined) yield* watch(undefined)
  })
