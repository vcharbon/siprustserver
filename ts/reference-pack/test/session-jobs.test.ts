/**
 * The jobs of a session over the reference lane (ADR-0092 items 7, 14 to 16):
 * a fuzz run that fails, its failure placed again and reduced; the calls of one
 * placed from the address the lane states for each party; a fuzz run stopped; campaigns of the workspace; the functions a pack adds. The suite
 * builds and drops its own database (`@sip/store/test-server`), and its
 * generator is that of `CALLFUZZ_BIN_DIR`. `TOOLCHAIN_TEST_SKIP=1` skips the
 * suite.
 */
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import { SessionClient } from "@sip/session"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { blocksOf, callIdOf, payloadOf, startLineOf } from "../collectors/capture/cut.ts"
import { base, FUZZ_BINARIES, skipping } from "./base-route.ts"
import { asked, CASES, onReference, opened, type Place, standing, until, valued } from "./session-harness.ts"

const DATABASE = await scratch("session_jobs_test")

beforeAll(async () => {
  if (!served) return
  await fresh(DATABASE)
  await on(DATABASE, migrated)
  Object.assign(process.env, { DATABASE_URL: urlFor(DATABASE), CALLFUZZ_BIN_DIR: FUZZ_BINARIES })
})

afterAll(async () => {
  if (served) await drop(DATABASE)
})

/** Runs `test` on a runner whose bound `named` is `value`. */
const bounded = async (named: string, value: string, test: () => Promise<void>): Promise<void> => {
  process.env[named] = value
  try {
    await test()
  } finally {
    delete process.env[named]
  }
}

/** Runs `test` on a runner that refuses every call before it calls anybody: no record of a call fits in a byte. Each call fails in the same way, whatever the speed of the box. */
const refusing = (test: () => Promise<void>): Promise<void> => bounded("B2BUA_CAP_RECORD_BYTES", "1", test)

/** Runs `test` on a runner that lets go of a call after its fifth message, so that every short call that is answered fails once the called party is reached. */
const failing = (test: () => Promise<void>): Promise<void> => bounded("B2BUA_MAX_MESSAGES_PER_CALL", "5", test)

/** The number of the job that `code` starts in session `id`. */
const jobOf = (place: Place, id: string, code: string) =>
  Effect.flatMap(asked(place, id, code), (answer) =>
    answer._tag === "Job" ? Effect.succeed(answer.id) : Effect.die(new Error(JSON.stringify(answer, null, 2))))

/** The Call-IDs of the packets of `capture` whose start line `holds`. */
const callsOf = (capture: Uint8Array, holds: (line: string) => boolean): ReadonlySet<string | undefined> =>
  new Set(blocksOf(capture).filter((block) => block.type === 6).map(payloadOf).filter((payload) => holds(startLineOf(payload))).map(callIdOf))

/** The Call-IDs of the packets of `place`'s system whose start line `holds`, its capture ended. */
const callsWith = ({ capture }: Place, holds: (line: string) => boolean): ReadonlySet<string | undefined> => callsOf(fs.readFileSync(capture), holds)

/** What is written so far of a capture the system still appends to: its bytes up to the end of its last whole block. */
const writtenSoFar = (capture: Buffer): Buffer => {
  let end = 0
  while (end + 8 <= capture.length && end + capture.readUInt32LE(end + 4) <= capture.length) {
    const length = capture.readUInt32LE(end + 4)
    if (length < 12) return capture
    end += length
  }
  return capture.subarray(0, end)
}

/** The Call-IDs of the packets `place`'s running system wrote so far whose start line `holds`; none before it opened its capture. */
const callsSoFar = ({ capture }: Place, holds: (line: string) => boolean): ReadonlySet<string | undefined> =>
  fs.existsSync(capture) ? callsOf(writtenSoFar(fs.readFileSync(capture)), holds) : new Set()

/** The source and the destination of each INVITE among the packets of `place`'s system, as `<ip:port> > <ip:port>`. */
const invitesOf = ({ capture }: Place): ReadonlyArray<string> =>
  blocksOf(fs.readFileSync(capture))
    .filter((block) => block.type === 6 && startLineOf(payloadOf(block)).startsWith("INVITE "))
    .map(({ bytes }) => {
      const packet = Buffer.from(bytes.subarray(28))
      const ports = (packet[0]! & 0x0f) * 4
      const side = (ip: number, port: number) => `${packet.subarray(ip, ip + 4).join(".")}:${packet.readUInt16BE(port)}`
      return `${side(12, ports)} > ${side(16, ports + 2)}`
    })

/** The address the lane file `text` states for `key`. */
const addressIn = (text: string, key: string): string => new RegExp(`^${key} = "([^"]+)"`, "m").exec(text)![1]!

describe.skipIf(!served || skipping)("the jobs of a session", () => {
  it("fuzz a lane the session holds idle, then place a failing call again and reduce it", () =>
    refusing(() =>
      onReference((place) =>
        Effect.gen(function*() {
          const { id } = yield* opened(place)
          yield* valued(place, id, `${CASES}yield* run(busy, { lane: "reference" })`, "0")
          expect(standing(place)).toHaveLength(1)

          const job = yield* jobOf(place, id, `yield* fuzz({ lane: "reference", cells: "end=caller-bye,talk=short", calls: 10, seed: 1 })`)
          const [state, over, failures] = yield* valued(
            place,
            id,
            `const over = yield* (yield* job(${job})).ended()\nconst failures = yield* over.failures()\nconst worst = failures[0]!`,
            `[over.state, over.over, failures.map(({ count, seed, line }) => ({ count, seed, line }))]`
          )
          expect([state, over]).toEqual(["done", 10])
          expect(failures[0]).toEqual({ count: expect.any(Number), seed: expect.stringMatching(/^0x[0-9a-f]+$/), line: expect.stringMatching(/\S/) })
          expect(standing(place)).toEqual([])

          yield* valued(place, id, `yield* run(busy, { lane: "reference" })`, "0")
          const [ladder, again, needs, steps] = yield* valued(
            place,
            id,
            `const again = yield* worst.replay({ times: 2 })\nconst cause = yield* worst.minimise()`,
            `[yield* worst.ladder(), [again.calls, again.failed], cause.needs, cause.steps]`
          )
          expect(ladder).toContain("INVITE")
          expect(again).toEqual([2, 2])
          expect(needs, steps).toBe("nothing it drew: the plainest call fails so")

          const reducing = yield* asked(place, id, "yield* worst.minimise()", 0)
          const call = reducing._tag === "Running" ? reducing.id : ""
          while ((yield* valued(place, id, "", `calls().find((one) => one.id === "${call}")?.progress ?? ""`)) === "") yield* Effect.sleep("20 millis")
          const { said } = yield* SessionClient.stop(place.root, id, "lane:reference")
          expect(said).toBe("the calls placed again on reference are stopped")
          expect(yield* valued(place, id, `const reduced = yield* wait("${call}")`, "[reduced._tag, reduced._tag === 'Failed' ? reduced.error.tag : '']")).toEqual(["Failed", "LaneUnready"])
        }))))

  it("place the drawn calls, and a failing one again, from the address the lane states for each party", () =>
    failing(() =>
      onReference((place) =>
        Effect.gen(function*() {
          const { id } = yield* opened(place)
          const job = yield* jobOf(place, id, `yield* fuzz({ lane: "reference", cells: "end=caller-bye,talk=short", calls: 2, seed: 1 })`)
          yield* valued(place, id, `const [worst] = yield* (yield* (yield* job(${job})).ended()).failures()`, "worst!.seed")
          const lane = fs.readFileSync(place.lane, "utf8")
          const [system, caller, called] = ["caller_side", "caller", "called"].map((key) => addressIn(lane, key))
          const parties = new Set([`${caller} > ${system}`, `${system} > ${called}`])
          expect(new Set(invitesOf(place))).toEqual(parties)

          fs.rmSync(place.capture)
          yield* valued(place, id, "yield* worst!.replay({ times: 1 })", "0")
          expect(new Set(invitesOf(place))).toEqual(parties)
        }), (lane) => lane.replace(/(\n\[fuzz\]\ncalled = "127\.0\.0\.)1:(\d+)"/, `$11:$2"\ncaller = "127.0.0.2:$2"\ntransfer = "127.0.0.3:$2"`))))

  it("stop a fuzz run, whose calls end by a BYE or a CANCEL", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const job = yield* jobOf(place, id, `yield* fuzz({ lane: "reference", cells: "end=caller-bye", calls: 200, cps: 10, seed: 1 })`)
        const exit = path.join(place.workspace, "runs", "_jobs", String(job), "exit")
        yield* until(() => fs.existsSync(exit) || callsSoFar(place, (line) => line.startsWith("ACK ")).size >= 5)
        const { said, status } = base({ workspace: place.workspace, database: DATABASE }, "job-cli.ts", "stop", String(job))
        expect([status, said]).toEqual([0, expect.stringContaining("stop requested")])

        expect(yield* valued(place, id, `const over = yield* (yield* job(${job})).ended()`, "[over.state, over.over < over.planned]")).toEqual(["stopped", true])
        expect(yield* asked(place, id, "yield* over.failures()")).toMatchObject({ _tag: "Failed", error: { tag: "JobUnread", next: expect.stringMatching(/\S/) } })
        const ended = callsWith(place, (line) => /^(BYE|CANCEL) /.test(line))
        expect(ended.size).toBeGreaterThan(0)
        expect([...callsWith(place, (line) => line.startsWith("SIP/2.0 180"))].filter((call) => !ended.has(call))).toEqual([])
      })))

  it("run a campaign of the workspace and one given by its files, and read them back", () =>
    onReference((place) =>
      Effect.gen(function*() {
        fs.mkdirSync(path.join(place.workspace, "cases"))
        fs.writeFileSync(path.join(place.workspace, "cases", "calls.ts"), `import { answered, busy, wrong } from "../cases.ts"\nexport default [answered, busy, wrong].map((one) => ({ ...one, case: one.id, claims: { "call-records": { count: 1 } } }))\n`)
        fs.writeFileSync(path.join(place.workspace, "rig.toml"), `[campaign.nightly]\ntitle = "Every night"\ncases = ["cases/*.ts"]\nlanes = ["simulated"]\n`)
        const { id } = yield* opened(place)
        expect(yield* valued(place, id, "", "(yield* campaign.list()).map(({ name, title, lanes }) => [name, title, lanes])")).toEqual([["nightly", "Every night", ["simulated"]]])

        const named = yield* jobOf(place, id, `yield* campaign.start("nightly")`)
        const files = yield* jobOf(place, id, `yield* campaign.start(["cases/calls.ts"], { lanes: ["reference"] })`)
        const read = (job: number) =>
          valued(
            place,
            id,
            `const ran = yield* (yield* (yield* job(${job})).ended()).result()`,
            `ran.map((one) => [one.lane, one.results.map((each) => [each.case, each.status, each.failures[0]?.seen, each.messages.length > 0])])`
          )
        const results = [["answered", "pass", null, true], ["busy", "pass", null, true], ["wrong", "failure", "486", true]]
        expect(yield* read(named)).toEqual([["simulated", results]])
        expect(yield* read(files)).toEqual([["reference", results]])
        expect(yield* asked(place, id, `yield* campaign.start("weekly")`)).toMatchObject({ _tag: "Failed", error: { tag: "JobRefused", next: expect.stringContaining("nightly") } })
      })))

  it("refuse to fuzz a lane that does not state where its system sends the calls", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        expect(yield* asked(place, id, `yield* fuzz({ lane: "reference" })`)).toMatchObject({
          _tag: "Failed",
          error: { tag: "JobRefused", next: expect.stringContaining("[fuzz]") }
        })
      }), (lane) => lane.replace(/\n\[fuzz\][^]*?(?=\n\[)/, "\n")))

  it("refuse words that no call spells before a job starts", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const refused = (cells: string) => asked(place, id, `yield* fuzz({ lane: "reference", cells: "${cells}" })`)
        expect(yield* refused("talk=shrt")).toMatchObject({ _tag: "Failed", error: { tag: "JobRefused", message: expect.stringContaining("no cell states talk=shrt") } })
        expect(yield* refused("end=caller-bye,end=callee-bye")).toMatchObject({ _tag: "Failed", error: { message: expect.stringContaining("keeps no cell") } })
      })))

  it("run a shape of the pack beside its example", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        expect(yield* valued(place, id, `const off = yield* run(callerCancels(500), { lane: "simulated" })`, "off.results.map(({ status, messages }) => [status, messages.some(({ method }) => method === 'CANCEL')])")).toEqual([["pass", true]])
        expect(yield* asked(place, id, `print(examples("shapes"), help("callerCancels"))`)).toMatchObject({ _tag: "Done", printed: expect.stringMatching(/Cancel a call after[\s\S]*cancels while it rings/) })
      })))
})
