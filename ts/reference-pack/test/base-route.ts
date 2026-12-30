/**
 * The base's corpus route as a test drives it: each of its entry points
 * (`ts/siprig/src/<module>`) run under the base's `tsx` over the reference
 * pack, a scratch workspace and a scratch store, with no variable of the
 * caller's own store or roots leaking in; and the store's rows a test reads
 * back. The extractor is `SIPFLOW_BIN`, else the release build of
 * `sip-pcap`'s `sipflow`.
 */
import { fresh, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import { type ChildProcess, spawn, spawnSync } from "node:child_process"
import * as fs from "node:fs"
import * as path from "node:path"
import { fileURLToPath } from "node:url"

export const PACK = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
export const CHECKOUT = path.resolve(PACK, "../..")
export const SIPRIG = path.join(CHECKOUT, "ts", "siprig")
const TSX = path.join(SIPRIG, "node_modules", ".bin", "tsx")
export const SIPFLOW = process.env["SIPFLOW_BIN"] ?? path.join(CHECKOUT, "target/release/sipflow")

/** The replay binary and the B2BUA runner a replay runs, found as the reference campaign's are (`reference-campaign.test.ts`). */
export const REPLAY = process.env["REPLAY_BIN"] ?? path.join(CHECKOUT, "target/debug/pivot-replay")
export const RUNNER = process.env["B2BUA_RUNNER_BIN"] ?? path.join(CHECKOUT, "target/debug/b2bua-runner")

/** The directory of the generator of drawn calls and of its reader. */
export const FUZZ_BINARIES = process.env["CALLFUZZ_BIN_DIR"] ?? path.join(CHECKOUT, "target/debug")

/** Whether the run skips the binary-bound suites; else the extractor must be built. */
export const skipping = process.env["TOOLCHAIN_TEST_SKIP"] === "1"
if (!skipping && !fs.existsSync(SIPFLOW)) {
  throw new Error(`no binary at ${SIPFLOW}: build it, name one with SIPFLOW_BIN, or skip the binary-bound suites with TOOLCHAIN_TEST_SKIP=1`)
}

/** Where a run of the base is: its workspace and its store's database. */
export interface Placed {
  readonly workspace: string
  readonly database: string
}

/** The variables of the caller's own store and roots, which a base run never inherits. */
const OWN = ["DATABASE_URL", "PGHOST", "PGPORT", "PGDATABASE", "SIPRIG_ENV", "SIPRIG_ARTIFACTS", "SIPRIG_SESSIONS"]

/** The environment a base run has at `placed`, `extra` over it. */
export const envOf = (placed: Placed, extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv => {
  const env: NodeJS.ProcessEnv = { ...process.env }
  for (const name of OWN) delete env[name]
  return {
    ...env,
    DATABASE_URL: urlFor(placed.database),
    SIPRIG_PACK: PACK,
    SIPRIG_WORKSPACE: placed.workspace,
    SIPRIG_LOCKS: path.join(placed.workspace, "locks"),
    SIPFLOW,
    REPLAY_BIN: REPLAY,
    B2BUA_RUNNER_BIN: RUNNER,
    CALLFUZZ_BIN_DIR: FUZZ_BINARIES,
    ...extra
  }
}

/** The base's entry point `module` run to its end with `args` at `placed`: its status and its output. */
export const base = (placed: Placed, module: string, ...args: ReadonlyArray<string>) => {
  const out = spawnSync(TSX, [path.join(SIPRIG, "src", module), ...args], { cwd: SIPRIG, encoding: "utf8", env: envOf(placed) })
  return { status: out.status, said: `${out.stdout}\n${out.stderr}` }
}

/** The base's entry point `module` started with `args` at `placed`, `extra` over its environment, its output into `log`. */
export const started = (placed: Placed, module: string, log: string, extra: NodeJS.ProcessEnv, ...args: ReadonlyArray<string>): ChildProcess => {
  const out = fs.openSync(log, "a")
  return spawn(TSX, [path.join(SIPRIG, "src", module), ...args], { cwd: SIPRIG, env: envOf(placed, extra), stdio: ["ignore", out, out] })
}

/** A fresh workspace at `placed`, `rig` as its `rig.toml`, over an empty store migrated by `siprig-store migrate`. */
export const prepared = async (placed: Placed, rig: string): Promise<void> => {
  await fresh(placed.database)
  const init = base(placed, "workspace-cli.ts", "init", placed.workspace)
  if (init.status !== 0) throw new Error(init.said)
  fs.writeFileSync(path.join(placed.workspace, "rig.toml"), rig)
  const migrate = base(placed, "store-cli.ts", "migrate")
  if (migrate.status !== 0) throw new Error(migrate.said)
}

/** Resolves once `holds` does, checking every 20 ms, with no deadline of its own (`docs/testing/test-clock.md`). */
export const until = async (holds: () => Promise<boolean>): Promise<void> => {
  while (!(await holds())) await new Promise((resolve) => setTimeout(resolve, 20))
}

/** What the store holds of the captures: the population, the cuts, the cases with their call keys and documents, the jobs. */
export const heldOf = Effect.gen(function*() {
  const sql = yield* SqlClient
  const population = yield* sql<{ readonly capture: string; readonly failed: string | null }>`
    SELECT capture, ingest_failed AS failed FROM population ORDER BY capture`
  const cuts = yield* sql<{ readonly capture: string; readonly broke: string | null }>`
    SELECT capture, broke FROM capture_cuts ORDER BY prep_id, capture`
  const cases = yield* sql<{ readonly caseId: string; readonly callKey: string; readonly document: unknown }>`
    SELECT cc.case_id AS "caseId", cc.call_key AS "callKey", d.document
    FROM cut_cases cc JOIN cases c ON c.hash = cc.case_hash JOIN case_documents d ON d.hash = c.document_hash
    ORDER BY cc.prep_id, cc.case_id`
  const jobs = yield* sql<{ readonly kind: string; readonly status: string }>`SELECT kind, status FROM jobs ORDER BY id`
  return { population, cuts, cases, jobs }
})
