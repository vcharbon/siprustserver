/**
 * The base's corpus route ingests and cuts a capture (`@sip/siprig`
 * `source-cli.ts`, `cut-cli.ts`, `base-deployment.ts`): the pack's committed
 * capture copied into a fresh workspace's pcap root, its store migrated by
 * `siprig-store migrate`, and `siprig-source add --cut --wait` run over it,
 * the workspace stating the reference runner's Call-ID derivation in its
 * `rig.toml`. The store then holds the capture in its population, its cut,
 * and the one case the call is, keyed by the Call-ID of the caller's leg (the
 * one the runner's leg derives its own from), whose document is the one the
 * base generator cuts from the same capture by hand (`capture-cut.ts`); the
 * ingest job closes done. The capture cut again by `siprig-cut` gets a second
 * cut holding the same case under the same id and key.
 *
 * The suite builds and drops its OWN database (`@sip/store/test-server`).
 */
import { drop, on, scratch, served } from "@sip/store/test-server"
import * as crypto from "node:crypto"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { base, heldOf, PACK, prepared, SIPFLOW, skipping } from "./base-route.ts"
import { cut, documentOf, ingest } from "./capture-cut.ts"

const CAPTURE = "basic-call.pcapng"
const work = fs.mkdtempSync(path.join(os.tmpdir(), "corpus-ingest-"))
const placed = { workspace: path.join(work, "ws"), database: await scratch("corpus_ingest_test") }

beforeAll(async () => {
  if (!served || skipping) return
  await prepared(placed,`[cut]\ncall_id_derivation = "counter-prefix"\n`)
  fs.copyFileSync(path.join(PACK, "capture", CAPTURE), path.join(placed.workspace, "pcaps", CAPTURE))
})

afterAll(async () => {
  fs.rmSync(work, { recursive: true, force: true })
  if (served) await drop(placed.database)
})

/** A cut document as the corpus states it: its source naming the capture file's SHA-256, as its ingest record holds it. */
const withCaptureHash = (document: unknown, file: string) => {
  const doc = document as { readonly case: { readonly source: Readonly<Record<string, unknown>> } }
  const sha = crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex")
  return { ...doc, case: { ...doc.case, source: { ...doc.case.source, capture_sha256: [sha] } } }
}

describe.skipIf(!served || skipping)("the base's corpus route, ingest and cut", () => {
  it("holds the capture, its cut and its one case, the document the base generator cuts by hand", async () => {
    const added = base(placed, "source-cli.ts", "add", path.join(placed.workspace, "pcaps", CAPTURE), "--cut", "--wait")
    expect(added.status, added.said).toBe(0)
    const held = await on(placed.database, heldOf)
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

  it("cuts the capture again into a second cut holding the same case, under the same id and key", async () => {
    const before = await on(placed.database, heldOf)
    const again = base(placed, "cut-cli.ts", CAPTURE)
    expect(again.status, again.said).toBe(0)
    const after = await on(placed.database, heldOf)
    expect(after.cuts).toEqual([{ capture: CAPTURE, broke: null }, { capture: CAPTURE, broke: null }])
    expect(after.cases).toEqual([before.cases[0], before.cases[0]])
  })
})
