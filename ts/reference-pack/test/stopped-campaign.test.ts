/**
 * A campaign job stopped during a held call on the reference lane (ADR-0092
 * item 12): both parties hang up, and the runner writes the record of a call
 * a party ended before it is stopped itself.
 *
 * The case's step holds the call: the operation bound to it says the call is
 * answered, then answers nothing. The run is stopped by interrupting its
 * fiber, as a signal to the job's process does; the signal itself is
 * `pivot-replay`'s own suite's. The suite builds and drops its OWN database
 * (`@sip/store/test-server`). The binaries are those of
 * `reference-campaign.test.ts`; `TOOLCHAIN_TEST_SKIP=1` skips the suite.
 */
import { NodeServices } from "@effect/platform-node"
import { BaseCampaign, manifestOf } from "@sip/siprig/base-campaign"
import { layerOf } from "@sip/siprig/base-campaign-services"
import { Jobs } from "@sip/store"
import { layerFromUrl } from "@sip/store/client"
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import * as Fiber from "effect/Fiber"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest"
import { blocksOf, callIdOf, payloadOf, startLineOf } from "../collectors/capture/cut.ts"
import { TAG } from "../step-cases.ts"
import { hostedWorkspace, type Written, writtenUnder } from "./hosted-workspace.ts"

const PACK = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const CHECKOUT = path.resolve(PACK, "../..")

/** The case form's module, by its path: a source outside the pack resolves no package. */
const BASIC_CASE = path.join(fs.realpathSync(path.join(PACK, "node_modules/@sip/basic-case")), "src/index.ts")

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

const SCRATCH = await scratch("stopped_campaign_test")
const work = fs.mkdtempSync(path.join(os.tmpdir(), "stopped-campaign-"))

beforeAll(async () => {
  if (!served) return
  await fresh(SCRATCH)
  await on(SCRATCH, migrated)
})

afterAll(async () => {
  fs.rmSync(work, { recursive: true, force: true })
  if (served) await drop(SCRATCH)
})

/** The workspace of a call held at its answer: its directory, its case source, what its runner writes, and the file its operation makes once the call is held. */
const holding = async () => {
  const dir = path.join(work, "workspace")
  const written = writtenUnder(dir, "b2bua-runner")
  const held = path.join(dir, "held")
  await hostedWorkspace(PACK, dir, written, false, `\n[operations.hold-call]\noperation = "hold-call"\n`)
  const operation = path.join(dir, "operations", "hold-call")
  fs.mkdirSync(operation, { recursive: true })
  fs.writeFileSync(
    path.join(operation, "operation.toml"),
    [`schema = "operation.v1"`, `name = "hold-call"`, `[timeouts]`, `inject_s = 80`, `[run]`, `inject = "./hold"`, `heal = "./release"`, ``].join("\n")
  )
  fs.writeFileSync(path.join(operation, "hold"), `#!/bin/sh\ntouch '${held}'\nexec sleep 80\n`, { mode: 0o755 })
  fs.writeFileSync(path.join(operation, "release"), "#!/bin/sh\n", { mode: 0o755 })
  fs.writeFileSync(path.join(dir, "rig.toml"), `[tags.${TAG}]\nlabel = "holds its call"\ndefault = "run"\nalone = true\n`)
  const source = path.join(dir, "held-case.ts")
  fs.writeFileSync(
    source,
    [
      `import { defineBasicCase } from ${JSON.stringify(BASIC_CASE)}`,
      `export default [defineBasicCase({`,
      `  title: "alice calls bob and holds",`,
      `  shape: "basic_call",`,
      `  caller: "sip:alice@atlanta.example.com",`,
      `  callee: "sip:bob@biloxi.example.com",`,
      `  final: [{ field: "status", eq: 200 }],`,
      `  tags: ["${TAG}"],`,
      `  steps: [{ operation: "hold-call", at: "answered" }],`,
      `  claims: { "call-records": { count: 1 } }`,
      `})]`,
      ``
    ].join("\n")
  )
  return { dir, source, written, held }
}

/** The campaign of `source` in `workspace` on the reference lane, writing under `out`. */
const campaign = (workspace: string, source: string, out: string) =>
  Effect.gen(function*() {
    const manifest = yield* manifestOf(PACK)
    const services = layerOf(layerFromUrl(urlFor(SCRATCH)), path.join(work, "sessions"), {
      env: "stop-test",
      checkout: CHECKOUT,
      pack: { dir: PACK, manifest }
    })
    return yield* Effect.gen(function*() {
      const job = yield* (yield* Jobs.Service).create({ kind: "campaign", args: {}, createdBy: "stop-test" })
      return yield* BaseCampaign.run({
        pack: PACK,
        workspace,
        lanes: "reference",
        out,
        runs: work,
        junit: undefined,
        job,
        env: "stop-test",
        site: "http://127.0.0.1:5175",
        replay: REPLAY,
        runner: RUNNER,
        pivotSchema: PIVOT_SCHEMA,
        collection: undefined,
        setup: [],
        sources: [source]
      })
    }).pipe(Effect.provide(services))
  }).pipe(Effect.provide(NodeServices.layer))

/** The Call-IDs of the BYEs the runner received, each once: a datagram of its capture to the port it listens on. */
const hungUpBy = (written: Written, ingressPort: number): ReadonlySet<string | undefined> =>
  new Set(
    blocksOf(fs.readFileSync(written.capture))
      .filter((block) => block.type === 6)
      .map(payloadOf)
      .filter((payload) => startLineOf(payload).startsWith("BYE ")
        && Buffer.from(payload.buffer, payload.byteOffset - 6, 2).readUInt16BE() === ingressPort)
      .map(callIdOf)
  )

describe.skipIf(!served || skipping)("a campaign stopped during a held call", () => {
  it("hangs up both legs and leaves the runner with no call before it stops the runner", async () => {
    const { dir, source, written, held } = await holding()
    const out = path.join(work, "run")
    const running = Effect.runFork(campaign(dir, source, out))
    await vi.waitFor(() => expect(fs.existsSync(held)).toBe(true), { timeout: 60_000, interval: 50 })
    await Effect.runPromise(Fiber.interrupt(running))
    const ingress = /caller_side = "127\.0\.0\.1:(\d+)"/.exec(fs.readFileSync(path.join(dir, "lanes", "reference.toml"), "utf8"))
    expect(hungUpBy(written, Number(ingress![1])).size, "a BYE from each party, on its own leg").toBe(2)
    const records = fs.readFileSync(written.cdr, "utf8").trim().split("\n").map((line) => JSON.parse(line) as { termination: { cause: string } })
    expect(records.map((record) => record.termination.cause), "the call ended by a party, not by the runner's stop").toEqual(["remote_bye"])
  })
})
