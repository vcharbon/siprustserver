/**
 * Campaigns of the reference pack side by side on one box, each standing its
 * own B2BUA runner on the real clock. Two on lanes with addresses and files of
 * their own overlap, both pass, and each names the other; a simulated one
 * started with them ends before they do. Two on one lane queue, and so do two
 * on lanes apart whose runners would listen at one operator address: the
 * second says for whom it waits, and both pass. A run waiting for a file a
 * job's collector holds says so on its job's row. A runner that cannot bind
 * its address leaves its campaign an error naming the address and the run that
 * was beside it.
 *
 * The suite builds and drops its OWN database (`@sip/store/test-server`), and
 * takes its locks under a root of its own. Its binaries are
 * `reference-campaign.test.ts`'s, named the same way.
 */
import { NodeServices } from "@effect/platform-node"
import { Beside, LaneUse, Roots } from "@sip/corpus"
import { BaseCampaign, manifestOf } from "@sip/siprig/base-campaign"
import { layerOf } from "@sip/siprig/base-campaign-services"
import { Batches, CampaignResults, CampaignRuns, Jobs, Verifications } from "@sip/store"
import { layerFromUrl } from "@sip/store/client"
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import * as dgram from "node:dgram"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest"
import { hostedWorkspace, writtenUnder } from "./hosted-workspace.ts"

const PACK = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const CHECKOUT = path.resolve(PACK, "../..")

const binary = (variable: string, fallback: string): string => process.env[variable] ?? path.join(CHECKOUT, fallback)
const REPLAY = binary("REPLAY_BIN", "target/debug/pivot-replay")
const RUNNER = binary("B2BUA_RUNNER_BIN", "target/debug/b2bua-runner")
const PIVOT_SCHEMA = binary("PIVOT_SCHEMA_BIN", "target/release/pivot-schema")

const skipping = process.env["TOOLCHAIN_TEST_SKIP"] === "1"
for (
  const [variable, file] of [["REPLAY_BIN", REPLAY], ["B2BUA_RUNNER_BIN", RUNNER], ["PIVOT_SCHEMA_BIN", PIVOT_SCHEMA]] as const
) {
  if (!skipping && !fs.existsSync(file)) {
    throw new Error(`no binary at ${file}: build it, name one with ${variable}, or skip the binary-bound suites with TOOLCHAIN_TEST_SKIP=1`)
  }
}

const SCRATCH = await scratch("side_by_side_test")
const work = fs.mkdtempSync(path.join(os.tmpdir(), "side-by-side-"))
const LOCKS = path.join(work, "locks")

/** The suite's lock root, as the campaigns read it off `SIPRIG_LOCKS`. */
const roots = Roots.layerWith({
  paths: () => Effect.die("unused"),
  pcapRoots: Effect.succeed([]),
  locks: Effect.succeed(LOCKS),
  bench: Effect.die("unused")
})

beforeAll(async () => {
  vi.stubEnv("SIPRIG_LOCKS", LOCKS)
  if (!served) return
  await fresh(SCRATCH)
  await on(SCRATCH, migrated)
})

afterAll(async () => {
  vi.unstubAllEnvs()
  fs.rmSync(work, { recursive: true, force: true })
  if (served) await drop(SCRATCH)
})

/** The reference campaign run once as `name` on `lane`, the workspace's where one is named: how it ended, when, and what its batch's lines say. */
const campaign = (name: string, lane: string, workspace?: string) =>
  Effect.gen(function*() {
    const manifest = yield* manifestOf(PACK)
    const services = layerOf(layerFromUrl(urlFor(SCRATCH)), path.join(work, "sessions"), {
      env: "side-by-side-test",
      checkout: CHECKOUT,
      pack: { dir: PACK, manifest }
    })
    return yield* Effect.gen(function*() {
      const job = yield* (yield* Jobs.Service).create({ kind: "campaign", args: {}, createdBy: "side-by-side-test" })
      const code = yield* BaseCampaign.run({
        pack: PACK,
        workspace,
        lanes: lane,
        out: path.join(work, name),
        runs: work,
        junit: undefined,
        job,
        env: "side-by-side-test",
        site: undefined,
        replay: REPLAY,
        runner: RUNNER,
        pivotSchema: PIVOT_SCHEMA,
        collection: undefined,
        setup: [],
        campaign: name
      })
      const endedAt = Date.now()
      const [run] = yield* (yield* CampaignRuns.Service).read(name, { limit: 1 })
      const [batch] = yield* (yield* Batches.Service).ofJob(job)
      const lines = yield* (yield* Verifications.Service).of({ scope: "batch", batchId: batch!.id })
      return { code, endedAt, results: run!.lanes[0]!.results, beside: lines.filter((line) => line.name === LaneUse.RUNS_BESIDE).map((line) => line.message) }
    }).pipe(Effect.provide(services))
  }).pipe(Effect.provide(NodeServices.layer))

/** The part whose file the job's `capture` collector holds from the job's first batch to its end: two runs of a lane naming it queue for it before their lane. */
const CAPTURE_PART = /^sip-capture = .*\n/m

/**
 * The workspace named `name` under the suite's directory, its reference lane
 * on free addresses and with files of its own, renamed `lane`, naming no
 * {@link CAPTURE_PART} where `uncaptured` is set.
 */
const workspaceOf = async (name: string, lane: string, uncaptured = false): Promise<string> => {
  const written = path.join(work, `${name}-written`)
  fs.mkdirSync(written)
  const dir = await hostedWorkspace(PACK, path.join(work, `${name}-workspace`), writtenUnder(written, "b2bua-runner"))
  const shipped = path.join(dir, "lanes", "reference.toml")
  const text = fs.readFileSync(shipped, "utf8")
  fs.rmSync(shipped)
  fs.writeFileSync(path.join(dir, "lanes", `${lane}.toml`), uncaptured ? text.replace(CAPTURE_PART, "") : text)
  return dir
}

/** `campaigns` run at once: how each ended, and each wait their output says, `noticed` run as it is said. */
const together = async (campaigns: ReadonlyArray<ReturnType<typeof campaign>>, noticed: () => void = () => {}) => {
  const waits: Array<string> = []
  const log = vi.spyOn(console, "log").mockImplementation((line: unknown) => {
    if (!String(line).startsWith("[lock] waiting for")) return
    waits.push(String(line))
    noticed()
  })
  const ran = await Effect.runPromise(Effect.all(campaigns, { concurrency: "unbounded" })).finally(() => log.mockRestore())
  return { ran, waits: [...new Set(waits)] }
}

/** What each job that waits for a lock waits on, as the jobs' rows say. */
const waitingOn = () =>
  Effect.runPromise(
    Effect.flatMap(SqlClient, (sql) => sql<{ on: string }>`SELECT waiting_on AS on FROM jobs WHERE waiting_on IS NOT NULL`).pipe(
      Effect.map((rows) => rows.map((row) => row.on)),
      Effect.provide(layerFromUrl(urlFor(SCRATCH)))
    )
  )

const passedOf = (ran: { readonly results: ReadonlyArray<CampaignResults.Result> }) => ran.results.map((result) => result.passed)

describe.skipIf(!served || skipping)("campaigns side by side", () => {
  it("on two lanes apart overlap and name each other, a simulated one with them waiting for neither", async () => {
    const [here, there] = [await workspaceOf("here", "here"), await workspaceOf("there", "there")]
    const [left, right, simulated] = await Effect.runPromise(
      Effect.all([campaign("left", "here", here), campaign("right", "there", there), campaign("aside", "simulated")], { concurrency: 3 })
    )
    expect([left.code, right.code, simulated.code]).toEqual([0, 0, 0])
    expect([passedOf(left), passedOf(right)]).toEqual([[true, true], [true, true]])
    expect(left.beside).toEqual([expect.stringMatching(/^ran at the same time: \S+.*right on there, pid \d+, since [^;]+$/)])
    expect(right.beside).toEqual([expect.stringMatching(/^ran at the same time: \S+.*left on here, pid \d+, since [^;]+$/)])
    expect(simulated.beside, "a simulated run measures no wall time").toEqual([])
    expect(simulated.endedAt).toBeLessThan(Math.min(left.endedAt, right.endedAt))
  })

  it("on one lane queue, the second saying for whom it waits, and both pass", async () => {
    const shared = await workspaceOf("shared", "reference", true)
    const { ran, waits } = await together([campaign("one", "reference", shared), campaign("two", "reference", shared)])
    expect(ran.map((one) => one.code)).toEqual([0, 0])
    expect(ran.map((one) => one.beside), "they never held the lane at once").toEqual([[], []])
    expect(waits).toEqual([expect.stringMatching(/^\[lock\] waiting for lane reference \(127\.0\.0\.1:\d+\), held by pid \d+ \(.+(one|two), since .+\)$/)])
  })

  it("on two lanes apart whose runners would share their operator addresses queue, the second naming the address", async () => {
    const [near, far] = [await workspaceOf("near", "near"), await workspaceOf("far", "far")]
    const part = path.join("targets", "b2bua-runner", "reference.toml")
    fs.copyFileSync(path.join(near, part), path.join(far, part))
    const operator = [...fs.readFileSync(path.join(near, part), "utf8").matchAll(/"([^"]+)"/g)].map((found) => found[1]!)
    const { ran, waits } = await together([campaign("nearer", "near", near), campaign("farther", "far", far)])
    expect(ran.map((one) => one.code)).toEqual([0, 0])
    expect(ran.map((one) => one.beside), "their runners never stood at once").toEqual([[], []])
    expect(waits).toHaveLength(1)
    expect(operator.some((address) => waits[0]!.includes(`(${address}), held by pid `)), waits[0]).toBe(true)
  })

  it("whose jobs capture into one file queue for it, the second's row naming who holds it", async () => {
    const captured = await workspaceOf("captured", "captured")
    let row: Promise<ReadonlyArray<string>> | undefined
    const { ran } = await together([campaign("before", "captured", captured), campaign("after", "captured", captured)], () => {
      row ??= waitingOn()
    })
    expect(ran.map((one) => one.code)).toEqual([0, 0])
    expect(await row).toEqual([expect.stringMatching(/, held by pid \d+ \(collector .*capture for captured.*, since /)])
  })

  it("whose runner cannot bind its address is an error naming it and the run beside it", async () => {
    const taken = await workspaceOf("taken", "taken")
    const ingress = /caller_side = "([^"]+)"/.exec(fs.readFileSync(path.join(taken, "lanes", "taken.toml"), "utf8"))![1]!
    const socket = dgram.createSocket("udp4")
    await new Promise<void>((resolve) => socket.bind(Number(ingress.split(":")[1]), "127.0.0.1", resolve))
    try {
      const neighbour = Beside.stated("the neighbour", "elsewhere").pipe(Effect.provide(roots), Effect.provide(NodeServices.layer))
      const { code, results } = await Effect.runPromise(Effect.scoped(Effect.andThen(neighbour, campaign("unbound", "taken", taken))))
      expect(code).toBe(2)
      for (const result of results) {
        expect(result.errorDetail).toContain(ingress)
        expect(result.errorDetail).toMatch(/Address already in use.*; ran at the same time: the neighbour on elsewhere, pid /)
      }
    } finally {
      socket.close()
    }
  })
})
