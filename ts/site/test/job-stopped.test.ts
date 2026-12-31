/** `/api/jobs`: a job stopped before its process could close its row shows as interrupted, one that ended with no stop as its row says. */
import type { Jobs } from "@sip/store"
import { Effect } from "effect"
import { afterAll, describe, expect, it } from "vitest"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { values } from "./fixture-pack.ts"
import { get } from "./server.ts"

const root = fs.mkdtempSync(path.join(os.tmpdir(), "site-job-stopped-"))
afterAll(() => fs.rmSync(root, { recursive: true, force: true }))

/** The store holding the one job 6, `running` with its process gone and its exit recorded, a stop asked of it where `stopped`. */
const storeOf = (stopped: boolean) => {
  const dir = fs.mkdtempSync(path.join(root, "job-"))
  fs.writeFileSync(path.join(dir, "log"), "")
  fs.writeFileSync(path.join(dir, "exit"), "143\n")
  let row: Jobs.Row = {
    id: 6,
    kind: "fuzz",
    requestId: null,
    lane: "lab",
    args: { lane: "lab" },
    status: "running",
    createdAt: "2026-01-01T00:00:00.000Z",
    createdBy: "test",
    pid: 2 ** 22 + 1,
    startedAt: "2026-01-01T00:00:00.000Z",
    finishedAt: null,
    exit: null,
    logPath: path.join(dir, "log"),
    waitingOn: null,
    sweepId: null,
    batchAt: null,
    batches: null,
    stopRequestedAt: stopped ? "2026-01-01T00:00:01.000Z" : null,
    stopGrace: stopped ? 30 : null,
    restartOf: null,
    planned: 10
  }
  const progress = { total: 10, landed: 0, pending: 10, goneRefused: 0, goneMissing: 0, passed: 0, failed: 0, skipped: 0, runs: 0, openRuns: 0 }
  return {
    jobs: {
      show: () => Effect.sync(() => ({ job: row, progress })),
      page: () => Effect.sync(() => ({ rows: [{ ...row, landed: 0, total: 10, failed: 0, gone: 0 }], total: 1 })),
      lineage: () => Effect.succeed({ ancestors: [], descendants: [] }),
      close: (_: number, { exit, status }: Jobs.CloseRequest) => Effect.sync(() => void (row = { ...row, status, exit, finishedAt: "2026-01-01T00:00:02.000Z" }))
    },
    verifications: { of: () => Effect.succeed([]) },
    batches: { ofJob: () => Effect.succeed([]) }
  }
}

const shown = async (stopped: boolean, at: string) => {
  const { json } = await get(values(), storeOf(stopped), at)
  const { exit, status } = (json as { readonly rows?: ReadonlyArray<Jobs.Row> }).rows?.[0] ?? json as Jobs.Row
  return [status, exit]
}

describe("a running job whose process is gone", () => {
  it.each(["/api/jobs/6", "/api/jobs"])("is interrupted at %s where a stop was asked of it", async (at) => {
    expect(await shown(true, at)).toEqual(["interrupted", 143])
  })

  it("stays as its row says where none was", async () => {
    expect(await shown(false, "/api/jobs/6")).toEqual(["running", null])
  })
})
