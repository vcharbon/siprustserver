/**
 * The base's corpus route ingests and cuts a capture (`@sip/siprig`
 * `source-cli.ts`, `base-deployment.ts`): the pack's committed capture copied
 * into a fresh workspace's pcap root, its store migrated by `siprig-store
 * migrate`, and `siprig-source add --cut --wait` run over it, the workspace
 * stating the reference runner's Call-ID derivation in its `rig.toml`. The
 * store then holds the capture in its population, its cut, and the one case
 * the call is, keyed by the Call-ID of the caller's leg (the one the runner's
 * leg derives its own from), whose document is the one the base generator
 * cuts from the same capture by hand (`capture-cut.ts`); the ingest job
 * closes done.
 *
 * The extractor is `SIPFLOW_BIN`, else the release build of `sip-pcap`'s
 * `sipflow`. The suite builds and drops its OWN database
 * (`@sip/store/test-server`).
 */
import { drop, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import { spawnSync } from "node:child_process"
import * as crypto from "node:crypto"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { cut, documentOf, ingest } from "./capture-cut.ts"

const PACK = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const CHECKOUT = path.resolve(PACK, "../..")
const SIPRIG = path.join(CHECKOUT, "ts", "siprig")
const TSX = path.join(SIPRIG, "node_modules", ".bin", "tsx")
const SIPFLOW = process.env["SIPFLOW_BIN"] ?? path.join(CHECKOUT, "target/release/sipflow")
const skipping = process.env["TOOLCHAIN_TEST_SKIP"] === "1"
if (!skipping && !fs.existsSync(SIPFLOW)) {
  throw new Error(`no binary at ${SIPFLOW}: build it, name one with SIPFLOW_BIN, or skip the binary-bound suites with TOOLCHAIN_TEST_SKIP=1`)
}

const CAPTURE = "basic-call.pcapng"
const DATABASE = await scratch("corpus_ingest_test")
const work = fs.mkdtempSync(path.join(os.tmpdir(), "corpus-ingest-"))
const workspace = path.join(work, "ws")

/** `siprig-<module>` of the base run with `args` over the workspace and the store: its status and its output. */
const base = (module: string, ...args: ReadonlyArray<string>) => {
  const env: NodeJS.ProcessEnv = { ...process.env }
  for (const name of ["DATABASE_URL", "PGHOST", "PGPORT", "PGDATABASE", "SIPRIG_ENV", "SIPRIG_ARTIFACTS", "SIPRIG_SESSIONS"]) delete env[name]
  const out = spawnSync(TSX, [path.join(SIPRIG, "src", module), ...args], {
    cwd: SIPRIG,
    encoding: "utf8",
    env: {
      ...env,
      DATABASE_URL: urlFor(DATABASE),
      SIPRIG_PACK: PACK,
      SIPRIG_WORKSPACE: workspace,
      SIPRIG_LOCKS: path.join(workspace, "locks"),
      SIPFLOW
    }
  })
  return { status: out.status, said: `${out.stdout}\n${out.stderr}` }
}

beforeAll(() => {
  if (!served) return
  expect(base("workspace-cli.ts", "init", workspace).status).toBe(0)
  fs.writeFileSync(path.join(workspace, "rig.toml"), `[cut]\ncall_id_derivation = "counter-prefix"\n`)
  fs.copyFileSync(path.join(PACK, "capture", CAPTURE), path.join(workspace, "pcaps", CAPTURE))
  expect(base("store-cli.ts", "migrate").status).toBe(0)
})

afterAll(async () => {
  fs.rmSync(work, { recursive: true, force: true })
  if (served) await drop(DATABASE)
})

/** A cut document as the corpus states it: its source naming the capture file's SHA-256, as its ingest record holds it. */
const withCaptureHash = (document: unknown, file: string) => {
  const doc = document as { readonly case: { readonly source: Readonly<Record<string, unknown>> } }
  const sha = crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex")
  return { ...doc, case: { ...doc.case, source: { ...doc.case.source, capture_sha256: [sha] } } }
}

/** What the store holds of the capture: its population row, its cuts, its cases with their call keys and documents, its ingest jobs. */
const heldOf = Effect.gen(function*() {
  const sql = yield* SqlClient
  const population = yield* sql<{ readonly capture: string; readonly failed: string | null }>`
    SELECT capture, ingest_failed AS failed FROM population`
  const cuts = yield* sql<{ readonly capture: string; readonly broke: string | null }>`SELECT capture, broke FROM capture_cuts`
  const cases = yield* sql<{ readonly caseId: string; readonly callKey: string; readonly document: unknown }>`
    SELECT cc.case_id AS "caseId", cc.call_key AS "callKey", d.document
    FROM cut_cases cc JOIN cases c ON c.hash = cc.case_hash JOIN case_documents d ON d.hash = c.document_hash`
  const jobs = yield* sql<{ readonly kind: string; readonly status: string }>`SELECT kind, status FROM jobs ORDER BY id`
  return { population, cuts, cases, jobs }
})

describe.skipIf(!served || skipping)("the base's corpus route, ingest and cut", () => {
  it("holds the capture, its cut and its one case, the document the base generator cuts by hand", async () => {
    const added = base("source-cli.ts", "add", path.join(workspace, "pcaps", CAPTURE), "--cut", "--wait")
    expect(added.status, added.said).toBe(0)
    const held = await on(DATABASE, heldOf)
    const artifacts = path.join(work, "by-hand", "artifacts")
    await ingest(SIPFLOW, artifacts, CAPTURE, path.join(PACK, "capture", CAPTURE))
    const out = path.join(work, "by-hand", "cut")
    cut(artifacts, CAPTURE, out, "counter-prefix")
    const [caseId] = fs.readdirSync(path.join(out, "cases"))
    const byHand = JSON.parse(fs.readFileSync(path.join(out, "cases", caseId!, `${caseId}.v3.json`), "utf8")) as unknown
    const legs = (JSON.parse(fs.readFileSync(documentOf(artifacts, CAPTURE), "utf8")) as { readonly legs: ReadonlyArray<{ readonly call_id: string }> })
      .legs.map((leg) => leg.call_id)
    const callerCallId = legs.find((one) => legs.some((other) => other.endsWith(`-${one}`) && /^\d+-/.test(other)))
    expect({
      population: held.population,
      cuts: held.cuts,
      cases: held.cases.map((one) => ({ caseId: one.caseId, callKey: one.callKey })),
      jobs: held.jobs
    }).toEqual({
      population: [{ capture: CAPTURE, failed: null }],
      cuts: [{ capture: CAPTURE, broke: null }],
      cases: [{ caseId, callKey: callerCallId }],
      jobs: [{ kind: "ingest", status: "done" }]
    })
    expect(held.cases[0]!.document).toEqual(withCaptureHash(byHand, path.join(PACK, "capture", CAPTURE)))
  })
})
