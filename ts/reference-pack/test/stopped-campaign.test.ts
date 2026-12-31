/**
 * A campaign job that ends during a held call on the reference lane (ADR-0092
 * item 12): both parties hang up, and the runner writes the record of a call
 * a party ended before it is stopped itself.
 *
 * The case's step holds the call: the operation bound to it says the call is
 * answered, then answers nothing. One run is stopped by interrupting its
 * fiber, as a signal to the job's process does; the other is
 * `siprig-campaign run` in a process group of its own, the whole group
 * killed. The suite builds and drops its OWN database
 * (`@sip/store/test-server`). The binaries are those of
 * `reference-campaign.test.ts`; `TOOLCHAIN_TEST_SKIP=1` skips the suite.
 */
import { NodeServices } from "@effect/platform-node"
import { BaseCampaign, manifestOf } from "@sip/siprig/base-campaign"
import { layerOf } from "@sip/siprig/base-campaign-services"
import { Jobs } from "@sip/store"
import { layerFromUrl } from "@sip/store/client"
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Cause from "effect/Cause"
import * as Effect from "effect/Effect"
import * as Exit from "effect/Exit"
import * as Fiber from "effect/Fiber"
import { SqlClient } from "effect/unstable/sql/SqlClient"
import { spawn } from "node:child_process"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { blocksOf, callIdOf, payloadOf, startLineOf } from "../collectors/capture/cut.ts"
import { TAG } from "../step-cases.ts"
import { hostedWorkspace, type Written, writtenUnder } from "./hosted-workspace.ts"

const PACK = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const CHECKOUT = path.resolve(PACK, "../..")
const CLI = path.join(CHECKOUT, "ts", "siprig", "src", "campaign-cli.ts")
const TSX = path.join(CHECKOUT, "ts", "siprig", "node_modules", ".bin", "tsx")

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

/** The workspace `name` of a call held at its answer: its directory, its case source, what its runner writes, and the file its operation writes its pid to once the call is held. */
const holding = async (name: string) => {
  const dir = path.join(work, name)
  const written = writtenUnder(dir, "b2bua-runner")
  const held = path.join(dir, "held")
  await hostedWorkspace(PACK, dir, written, false, `\n[operations.hold-call]\noperation = "hold-call"\n`)
  const operation = path.join(dir, "operations", "hold-call")
  fs.mkdirSync(operation, { recursive: true })
  fs.writeFileSync(
    path.join(operation, "operation.toml"),
    [`schema = "operation.v1"`, `name = "hold-call"`, `[timeouts]`, `inject_s = 80`, `[run]`, `inject = "./hold"`, `heal = "./release"`, ``].join("\n")
  )
  fs.writeFileSync(path.join(operation, "hold"), `#!/bin/sh\necho $$ > '${held}'\nexec sleep 80\n`, { mode: 0o755 })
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

/** Resolves once `holds` does, checking every 20 ms, with no deadline but the test's. */
const until = async (holds: () => boolean): Promise<void> => {
  while (!holds()) await new Promise((resolve) => setTimeout(resolve, 20))
}

/** Resolves once `held` is written; rejects as soon as `ended` names how the campaign that writes it ended. */
const callHeld = async (held: string, ended: () => string | undefined): Promise<void> => {
  await until(() => fs.existsSync(held) || ended() !== undefined)
  if (!fs.existsSync(held)) throw new Error(`the campaign ended before its call was held: ${ended()}`)
}

/** The words of process `pid`'s command line; none once it ended. */
const commandOf = (pid: string): ReadonlyArray<string> => {
  try {
    return fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0").filter((word) => word !== "")
  } catch {
    return []
  }
}

/** The batch processes over a batch-spec under this suite's scratch. */
const batches = (): ReadonlyArray<string> =>
  fs.readdirSync("/proc").filter((pid) => {
    const words = /^\d+$/.test(pid) ? commandOf(pid) : []
    return words[1] === "batch" && words[2]?.startsWith(work) === true
  })

/** The causes of the call records the runner wrote. */
const causesOf = (written: Written): ReadonlyArray<string> =>
  fs.readFileSync(written.cdr, "utf8").trim().split("\n")
    .map((line) => (JSON.parse(line) as { termination: { cause: string } }).termination.cause)

/** The port the runner of the workspace `dir` listens on. */
const ingressOf = (dir: string): number =>
  Number(/caller_side = "127\.0\.0\.1:(\d+)"/.exec(fs.readFileSync(path.join(dir, "lanes", "reference.toml"), "utf8"))![1])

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

describe.skipIf(!served || skipping)("a campaign that ends during a held call", () => {
  it("hangs up both legs and leaves the runner with no call before it stops the runner", async () => {
    const { dir, source, written, held } = await holding("stopped")
    const running = Effect.runFork(campaign(dir, source, path.join(work, "run-stopped")))
    let ended: string | undefined
    void Effect.runPromise(Fiber.await(running)).then((exit) => {
      ended = Exit.isSuccess(exit) ? "it succeeded" : Cause.pretty(exit.cause)
    })
    await callHeld(held, () => ended)
    await Effect.runPromise(Fiber.interrupt(running))
    expect(hungUpBy(written, ingressOf(dir)).size, "a BYE from each party, on its own leg").toBe(2)
    expect(causesOf(written), "the call ended by a party, not by the runner's stop").toEqual(["remote_bye"])
    const [stored] = await on(SCRATCH, Effect.flatMap(SqlClient, (sql) => sql<{ readonly detail: string }>`SELECT detail FROM runs ORDER BY id DESC LIMIT 1`))
    expect(stored?.detail).toBe("the run was stopped before its report")
  })

  it("hangs up both legs and leaves no batch process where the campaign's whole process group is killed", async () => {
    const { dir, source, written, held } = await holding("killed")
    const said = path.join(dir, "campaign.log")
    const log = fs.openSync(said, "w")
    const running = spawn(TSX, [CLI, "run", "--lanes", "reference", "--sources", source, "--out", path.join(work, "run-killed")], {
      detached: true,
      stdio: ["ignore", log, log],
      env: {
        ...process.env,
        SIPRIG_PACK: PACK,
        SIPRIG_WORKSPACE: dir,
        SIPRIG_ENV: "stop-test",
        SIPRIG_SESSIONS: path.join(work, "sessions"),
        DATABASE_URL: urlFor(SCRATCH),
        REPLAY_BIN: REPLAY,
        PIVOT_SCHEMA_BIN: PIVOT_SCHEMA,
        B2BUA_RUNNER_BIN: RUNNER
      }
    })
    fs.closeSync(log)
    let ended: string | undefined
    running.once("exit", (code, signal) => {
      ended = `exit ${code}, signal ${signal}: ${fs.readFileSync(said, "utf8")}`
    })
    await callHeld(held, () => ended)
    const runner = fs.readFileSync(written.pid, "utf8").trim()
    try {
      expect(batches(), "the campaign's one batch process").toHaveLength(1)
      process.kill(-running.pid!, "SIGKILL")
      await until(() => batches().length === 0)
    } finally {
      process.kill(Number(runner), "SIGTERM")
      process.kill(Number(fs.readFileSync(held, "utf8")), "SIGTERM")
      await until(() => commandOf(runner).length === 0)
    }
    expect(hungUpBy(written, ingressOf(dir)).size, "a BYE from each party, on its own leg").toBe(2)
    expect(causesOf(written), "the call ended by a party, not by the runner's stop").toEqual(["remote_bye"])
  })
})
