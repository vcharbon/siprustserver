/**
 * A fuzz job on a simulated lane, its calls placed by the program that the lane
 * names: a stand-in that keeps to the contract of one
 * (`fixtures/programs/places-calls.mjs`), found on the `PATH`. Its run is
 * judged, read, placed again and reduced by the reader of `CALLFUZZ_BIN_DIR`.
 * The suite builds and drops its own database.
 */
import { drop, fresh, migrated, on, scratch, served, urlFor } from "@sip/store/test-server"
import * as Effect from "effect/Effect"
import { execFileSync } from "node:child_process"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { base, FUZZ_BINARIES, skipping } from "./base-route.ts"
import { asked, onReference, opened, type Place, valued } from "./session-harness.ts"

const DATABASE = await scratch("session_fuzz_simulated_test")

beforeAll(async () => {
  if (!served) return
  await fresh(DATABASE)
  await on(DATABASE, migrated)
  const programs = path.join(import.meta.dirname, "fixtures", "programs")
  Object.assign(process.env, { DATABASE_URL: urlFor(DATABASE), CALLFUZZ_BIN_DIR: FUZZ_BINARIES, PATH: `${programs}${path.delimiter}${process.env["PATH"]}` })
})

afterAll(async () => {
  if (served) await drop(DATABASE)
})

/** Writes the simulated lane `paused` of `place`, whose file ends with `table`. */
const stating = ({ workspace }: Place, table: string) =>
  Effect.sync(() => fs.writeFileSync(path.join(workspace, "lanes", "paused.toml"), `schema = "lane.v1"\nclock = "simulated"\n${table}`))

describe.skipIf(!served || skipping)("a fuzz job on a simulated lane", () => {
  it("places its calls by the program the lane names, then places a failing one again and reduces it", () =>
    onReference((place) =>
      Effect.gen(function*() {
        yield* stating(place, `[fuzz]\ngenerator = "places-calls.mjs"\ncells = "end!=keepalive-unanswered"\nrates = ["refer=0"]\nblack_box = true\n`)
        const { id } = yield* opened(place)
        const job = yield* asked(place, id, `const { id: fuzzing } = yield* fuzz({ lane: "paused", cells: "end=callee-bye", calls: 10, cps: 3, seed: 1 })`)
        expect(job).toMatchObject({ _tag: "Done" })
        expect(yield* valued(place, id, "const over = yield* (yield* job(fuzzing)).ended()\nconst failures = yield* over.failures()\nconst worst = failures[0]!", "[over.state, over.over, failures.map(({ count, line }) => [count, line])]"))
          .toEqual(["done", 10, [[5, expect.stringContaining("status_400")]]])

        const [ladder, again, cause, steps] = yield* valued(
          place,
          id,
          "const again = yield* worst.replay({ times: 4 })\nconst cause = yield* worst.minimise()",
          "[yield* worst.ladder(), [again.calls, again.failed], [cause.needs, cause.form], cause.steps]"
        )
        expect(ladder).toContain("400 Bad Request")
        expect(again).toEqual([4, 4])
        expect(cause).toEqual(["head:fold", "none"])

        const [, command, shortest] = /^ *(CALLFUZZ_DRAWS=(\S+)\/draws\.jsonl .+)$/m.exec(steps)!
        execFileSync("sh", ["-c", command!])
        expect(fs.readdirSync(shortest!)).toEqual(["call-outcomes.jsonl", "draws.jsonl", "load-result.json", "message-log.jsonl"])
      })))

  it("judges what the parties of its calls heard", () =>
    onReference((place) =>
      Effect.gen(function*() {
        yield* stating(place, `[fuzz]\ngenerator = "places-calls.mjs"\n`)
        const { id } = yield* opened(place)
        const job = yield* asked(place, id, `const { id: talking } = yield* fuzz({ lane: "paused", calls: 2, seed: 1, audio: true })`)
        expect(job).toMatchObject({ _tag: "Done" })
        expect(yield* valued(place, id, "const over = yield* (yield* job(talking)).ended()", "(yield* over.failures()).map(({ count, line }) => [count, line]).sort()"))
          .toEqual([[1, expect.stringContaining("media-lost")], [1, expect.stringContaining("status_400")]])
      })))

  it("judges their audio where the lane states it and the job does not say otherwise, and says where it did not", () =>
    onReference((place) =>
      Effect.gen(function*() {
        yield* stating(place, `[fuzz]\ngenerator = "places-calls.mjs"\naudio = true\n`)
        const { id } = yield* opened(place)
        const over = (options: string) =>
          valued(
            place,
            id,
            `const over = yield* (yield* job((yield* fuzz({ lane: "paused", calls: 2, seed: 1${options} })).id)).ended()`,
            `[over.audio, (yield* over.failures()).some(({ line }) => line.includes("media-lost")), (yield* over.log()).includes("audio not checked")]`
          )
        expect(yield* over("")).toEqual([true, true, false])
        expect(yield* over(", audio: false")).toEqual([false, false, true])
        expect(yield* asked(place, id, "over")).toMatchObject({ value: expect.stringContaining("audio not checked") })
      })))

  it("judges their audio as the lane states in a run by hand that does not say otherwise, its job told so", () =>
    onReference((place) =>
      Effect.gen(function*() {
        yield* stating(place, `[fuzz]\ngenerator = "places-calls.mjs"\naudio = true\n`)
        const { id } = yield* opened(place)
        const last = yield* valued(place, id, `const { id: last } = yield* fuzz({ lane: "paused", calls: 1, seed: 1 })\nyield* (yield* job(last)).ended()`, "last")
        const byHand = (...said: ReadonlyArray<string>) => base({ workspace: place.workspace, database: DATABASE }, "fuzz-cli.ts", "--lane", "paused", "--calls", "2", "--seed", "1", ...said).said
        expect(byHand()).toContain("media-lost")
        expect(byHand("--no-audio")).toContain("audio not checked")
        expect(yield* valued(place, id, "", `[(yield* job(${last + 1})).audio, (yield* job(${last + 2})).audio]`)).toEqual([true, false])
      })))

  it("does not pass calls asked to talk whose audio the program did not write", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const silent = path.join(place.root, "places-silent-calls")
        fs.writeFileSync(silent, `#!/bin/sh\nplaces-calls.mjs "$@" || exit\nfor word; do\n  [ "$last" != --out-dir ] || rm "$word/audio.jsonl"\n  last=$word\ndone\n`, { mode: 0o755 })
        yield* stating(place, `[fuzz]\ngenerator = "${silent}"\n`)
        const { id } = yield* opened(place)
        const job = yield* asked(place, id, `const { id: talking } = yield* fuzz({ lane: "paused", calls: 2, seed: 1, audio: true })`)
        expect(job).toMatchObject({ _tag: "Done" })
        expect(yield* valued(place, id, "const over = yield* (yield* job(talking)).ended()", "[over.state, yield* over.log()]"))
          .toEqual(["failed", expect.stringContaining("audio.jsonl")])
      })))
})
