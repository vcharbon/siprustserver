/**
 * The pack's own calls in a workspace of a session: a file that annotates a
 * cell loads, and the messages no stack writes (`calls/raw-messages.ts`,
 * `calls/near-raw.ts`, `calls/raw-invite.ts`), whose bytes are resources of
 * their case, run on the simulated lane and on the reference one, where each
 * comes to what a campaign gives it. The suite builds and drops its own
 * database (`@sip/store/test-server`). `TOOLCHAIN_TEST_SKIP=1` skips it.
 */
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { PACK, skipping } from "./base-route.ts"
import { asked, onReference, opened, type Place, valued } from "./session-harness.ts"

const DATABASE = await scratch("session_shipped_calls_test")

beforeAll(async () => {
  if (!served) return
  await fresh(DATABASE)
  await on(DATABASE, migrated)
  process.env["DATABASE_URL"] = urlFor(DATABASE)
})

afterAll(async () => {
  if (served) await drop(DATABASE)
})

const FILES = ["raw-messages", "near-raw", "raw-invite"].map((name) => `calls/${name}.ts`)

/** The cases that pass wherever they run: the others need a lane that routes an INVITE by its own lines, or one that reads no Call-ID. */
const ANYWHERE = ["content-length-past-the-body", "no-max-forwards", "raw-cancel", "raw-refusal", "stray-bye"]

const READ = "results.map((one) => [one.case, one.status, one.failures] as const).sort(([a], [b]) => a < b ? -1 : 1)"

/** Puts the pack's calls in the workspace of `place`, their silences short enough for a real clock. */
const copied = ({ workspace }: Place): void => {
  const calls = path.join(workspace, "calls")
  fs.cpSync(path.join(PACK, "calls"), calls, { recursive: true })
  const raw = path.join(calls, "raw-messages.ts")
  fs.writeFileSync(raw, fs.readFileSync(raw, "utf8").replace("SILENCE_MS = 33_000", "SILENCE_MS = 1_000"))
}

describe.skipIf(!served || skipping)("the pack's calls in a session", () => {
  it("run where they send messages no stack writes, on each lane as in a campaign", () =>
    onReference((place) =>
      Effect.gen(function*() {
        copied(place)
        const { id } = yield* opened(place)
        yield* asked(place, id, `const stated = (yield* Effect.all(${JSON.stringify(FILES)}.map((file) => load(file)))).flat()`)
        const simulated = yield* valued(place, id, `const quick = yield* run(stated, { lane: "simulated" })`, `quick.${READ}`)
        expect(simulated).toEqual([...ANYWHERE, "no-call-id", "no-sip", "raw-invite"].sort().map((name) => [name, "pass", []]))

        const started = yield* asked(place, id, `yield* campaign.start(${JSON.stringify(FILES)}, { lanes: ["reference"] })`)
        const job = started._tag === "Job" ? started.id : expect.fail(JSON.stringify(started))
        const inCampaign = yield* valued(place, id, `const [stored] = yield* (yield* (yield* job(${job})).ended()).result()`, `stored!.${READ}`)
        const inSession = yield* valued(place, id, `const real = yield* run(stated, { lane: "reference" })`, `real.${READ}`)
        expect(inSession).toEqual(inCampaign)
        expect(inSession).toEqual(expect.arrayContaining(ANYWHERE.map((name) => [name, "pass", []])))
      })))

  it("are named by the help of `run`, whose examples name the page that tells how a message is sent whole", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        expect(yield* asked(place, id, "print(help(run))")).toMatchObject({ _tag: "Done", printed: expect.stringMatching(/sendRaw.*examples\("run"\)/) })
        expect(yield* asked(place, id, `print(examples("run"))`)).toMatchObject({ _tag: "Done", printed: expect.stringMatching(/a message at a time: \/.*basic-case\/README\.md/) })
      })))

  it("are refused where a message they send whole changed to one that does not hold, their document the same", () =>
    onReference((place) =>
      Effect.gen(function*() {
        copied(place)
        const { id } = yield* opened(place)
        const answer = yield* asked(place, id, `const [raw] = yield* load("calls/raw-invite.ts")
const sound = yield* run(raw!, { lane: "simulated" })
const resources = Object.fromEntries(Object.keys(raw!.resources).map((ref) => [ref, "\${leg:A.nowhere}"]))
yield* run({ ...raw!, resources }, { lane: "simulated" })`)
        expect(answer).toMatchObject({ _tag: "Failed", names: expect.arrayContaining(["sound"]), error: { tag: "CaseBroken", message: expect.stringContaining("accessor/malformed") } })
      })))

  it("load where a type alone names a package the session does not offer, and are told what it offers where a value does", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const file = (line: string, stated: string) =>
          fs.writeFileSync(path.join(place.workspace, "annotated.ts"), `import { answered } from "./cases.ts"\n${line}\n${stated}\nexport default [answered]\n`)
        file(`import type { CompiledCell } from "@sip/rig"`, `export const one: CompiledCell.CompiledCell = answered`)
        expect(yield* valued(place, id, `const annotated = yield* load("annotated.ts")`, "annotated.length")).toBe(1)
        file(`import { CompiledCell } from "@sip/rig"`, `export const write = CompiledCell.write`)
        expect(yield* asked(place, id, `yield* load("annotated.ts")`)).toMatchObject({
          _tag: "Failed",
          error: { message: expect.stringMatching(/annotated\.ts:2:\d+.*A session offers .*@sip\/basic-case/) }
        })
      })))
})
