/**
 * What a session offers by name, in a workspace that holds no package: the
 * case of `examples("audio")` saved as it is printed, with an import of
 * `effect`, passes in the session, in a campaign started from it and under
 * `siprig-campaign validate`, over the pack in this checkout and over one laid
 * out as an image has it, a copy elsewhere with its packages linked. A module
 * the pack does not declare (`pack.toml` `[modules] imports`) is refused with
 * those it does, and `help` prints what each declares. The suite builds and drops its own database
 * (`@sip/store/test-server`). `TOOLCHAIN_TEST_SKIP=1` skips it.
 */
import { manifestOf } from "@sip/siprig/base-campaign"
import { sessionModulesOf } from "@sip/siprig/base-session-modules"
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import { spawnSync } from "node:child_process"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { PACK, SIPRIG, skipping } from "./base-route.ts"
import { asked, onReference, opened, type Place, valued } from "./session-harness.ts"

const DATABASE = await scratch("session_imports_test")

beforeAll(async () => {
  if (!served) return
  await fresh(DATABASE)
  await on(DATABASE, migrated)
  process.env["DATABASE_URL"] = urlFor(DATABASE)
})

afterAll(async () => {
  if (served) await drop(DATABASE)
})

const KIT = "@sip/reference-pack/calls/shared/media/kit.ts"
const OFFERED = [`@sip/reference-pack/calls/shared/call.ts`, KIT, `@sip/reference-pack/calls/shared/media/matrix.ts`]

/** The pack as an image has it: its tree in a directory of its own, its packages those of this checkout. */
const imaged = ({ root }: Place): string => {
  const pack = path.join(root, "pack")
  fs.cpSync(PACK, pack, { recursive: true, filter: (file) => !["node_modules", "test"].includes(path.basename(file)) })
  fs.symlinkSync(path.join(PACK, "node_modules"), path.join(pack, "node_modules"))
  return pack
}

/** A session over the pack at `pack`. */
const over = (place: Place, pack: string) =>
  Effect.gen(function*() {
    process.env["SIPRIG_PACK"] = pack
    const manifest = yield* Effect.orDie(manifestOf(pack))
    return (yield* opened(place, { modules: sessionModulesOf({ dir: pack, manifest }) })).id
  })

/** `siprig-campaign validate` of the workspace's `file`, on the pack of the environment. */
const validated = ({ workspace }: Place, file: string) => {
  const ran = spawnSync(path.join(SIPRIG, "node_modules", ".bin", "tsx"), [path.join(SIPRIG, "src", "campaign-cli.ts"), "validate", "--sources", path.join(workspace, file)], { encoding: "utf8" })
  return { code: ran.status, said: `${ran.stdout}${ran.stderr}` }
}

/** Has node read the files of the workspace as ES modules, not as CommonJS, which looks for a package in other places. */
const asModules = ({ workspace }: Place): void => fs.writeFileSync(path.join(workspace, "package.json"), `{ "type": "module" }`)

const withMedia = (lane: string): string => lane.replace("media = false", "media = true")

describe.skipIf(!served || skipping)("a module the pack offers by name", () => {
  for (const [where, laid] of [
    ["in this checkout", () => PACK],
    ["laid out as in an image", (place: Place) => (asModules(place), imaged(place))]
  ] as const) {
    it(`serves a case saved from the example of a hold, the pack ${where}`, () =>
      onReference((place) =>
        Effect.gen(function*() {
          const id = yield* over(place, laid(place))
          const answer = yield* asked(place, id, `print(examples("audio"))`)
          const printed = answer._tag === "Done" ? answer.printed : expect.fail(JSON.stringify(answer))
          const example = printed.slice(printed.indexOf("// Hold a call"))
          expect(example).toContain(`from "${KIT}"`)
          expect(example.match(/.*FreeSWITCH.*/)?.[0]).toContain(`{ reinvites: "answered" }`)
          expect(yield* asked(place, id, example)).toMatchObject({ _tag: "Done", printed: expect.stringContaining("1 passed") })
          const saved = `import * as Effect from "effect/Effect"\n${example.slice(0, example.indexOf("const paused"))}export default Effect.runSync(Effect.succeed([held]))\n`
          fs.writeFileSync(path.join(place.workspace, "held.ts"), saved)

          const run = `const again = yield* run(yield* load("held.ts"), { lane: "reference" })`
          expect(yield* valued(place, id, run, "again.results.map(({ failures, status }) => [status, failures])")).toEqual([["pass", []]])
          const started = yield* asked(place, id, `yield* campaign.start(["held.ts"], { lanes: ["reference"] })`)
          const job = started._tag === "Job" ? started.id : expect.fail(JSON.stringify(started))
          const stored = `const [stored] = yield* (yield* (yield* job(${job})).ended()).result()`
          expect(yield* valued(place, id, stored, "stored!.results.map(({ failures, status }) => [status, failures])")).toEqual([["pass", []]])
          expect(validated(place, "held.ts")).toMatchObject({ code: 0, said: expect.stringContaining("1 cell(s) from 1 case source(s), 0 problem(s)") })
        }), withMedia))
  }

  it("is offered alone: another one of the pack is refused with those it offers, whichever way node reads the file", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const id = yield* over(place, PACK)
        const line = `import { moveCases } from "@sip/reference-pack/calls/shared/media/moves.ts"`
        fs.writeFileSync(path.join(place.workspace, "other.ts"), `${line}\nexport default moveCases({ reinvites: "relayed" })\n`)
        const offered = new RegExp(["effect", "@sip/basic-case", ...OFFERED].map((name) => `${name}.*`).join(""))
        expect(yield* asked(place, id, line)).toMatchObject({ _tag: "Rejected", errors: [{ message: expect.stringMatching(offered) }] })
        expect(yield* asked(place, id, `yield* load("other.ts")`)).toMatchObject({ _tag: "Failed", error: { message: expect.stringMatching(offered) } })
        expect(validated(place, "other.ts")).toEqual({ code: 1, said: expect.stringMatching(offered) })
        asModules(place)
        expect(validated(place, "other.ts")).toEqual({ code: 1, said: expect.stringMatching(offered) })
      })))

  it("is printed by `help`, its declarations with their doc comments, whole in one answer; under a pack that offers another's too", () =>
    onReference((place) =>
      Effect.gen(function*() {
        for (const pack of [PACK, path.join(PACK, "..", "foreign-system-example")]) {
          const id = yield* over(place, pack)
          expect(yield* asked(place, id, "print(help())")).toMatchObject({ printed: expect.stringMatching(new RegExp(OFFERED.map((name) => `${name}: \\S.*\\n\\s*`).join(""))) })
          const helped = yield* asked(place, id, `print(help(...${JSON.stringify(OFFERED)}))`)
          expect(helped).toMatchObject({ _tag: "Done", printed: expect.stringMatching(/export declare const dial[^]*class MediaCall[^]*connect\(\): Answered[^]*mediaMatrix/) })
          expect(helped).not.toHaveProperty("cut")
          expect(helped).toMatchObject({ printed: expect.not.stringMatching(/\bprivate\b/) })
        }
      })))
})
