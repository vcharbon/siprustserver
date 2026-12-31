/**
 * The examples a session gives of its runs, each run as it is printed, and what
 * they are where no lane carries media; the paths they name, which are there.
 */
import { SessionClient } from "@sip/session"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { describe, expect, it } from "vitest"
import { PACK, skipping } from "./base-route.ts"
import { asked, onReference, opened, type Place, valued } from "./session-harness.ts"

/** The examples of `topic`, one text each. */
const examplesOf = (place: Place, id: string, topic: string) =>
  Effect.flatMap(asked(place, id, `print(examples("${topic}"))`), (answer) =>
    answer._tag === "Done" ? Effect.succeed(answer.printed.split(/\n\n(?=\/\/ [A-Z])/)) : Effect.die(new Error(JSON.stringify(answer))))

interface Stretch {
  readonly listener: string
  readonly from: number
  readonly to: number
  readonly file: string
}

/** How far the edge of a stretch may stand from the first and the last sample, in seconds: two packets. */
const EDGE = 0.04

/** The file `stretches` name, read against them: how long it is, and the instants at which it is silent within one or sounds between them. */
const readAgainst = (stretches: ReadonlyArray<Stretch>) => {
  const wav = fs.readFileSync(stretches[0]!.file)
  const samples = Array.from({ length: (wav.length - 44) / 2 }, (_, n) => wav.readInt16LE(44 + n * 2))
  const frames = Array.from({ length: Math.floor(samples.length / 160) }, (_, n) => ({
    at: n * 0.02,
    sounds: samples.slice(n * 160, (n + 1) * 160).some((sample) => sample !== 0)
  }))
  const near = (at: number, by: number) => stretches.some(({ from, to }) => at > from - by && at + 0.02 < to + by)
  const odd = frames.filter(({ at, sounds }) => (sounds ? !near(at, EDGE) : near(at, -EDGE)))
  return { seconds: samples.length / 8000, odd: odd.map(({ at }) => at) }
}

describe.skipIf(skipping)("the examples of a run", () => {
  it("name the lane of another pack on the real clock, whose system no example of this pack knows", () =>
    onReference((place) =>
      Effect.gen(function*() {
        process.env["SIPRIG_PACK"] = path.join(PACK, "..", "foreign-system-example")
        delete process.env["SIPRIG_WORKSPACE"]
        const { id } = yield* opened(place)
        for (const topic of ["run", "fuzz", "campaign", "audio", "flow"]) {
          const named = (yield* examplesOf(place, id, topic)).join("\n").match(/\blanes?: \[?"([^"]+)"/g) ?? []
          expect(new Set(named.map((one) => one.replace(/.*"(.+)"/, "$1")).filter((lane) => lane !== "simulated")), topic).toEqual(new Set(["freeswitch"]))
        }
      })))

  it("run each by itself, the first call of a session", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const examples = yield* examplesOf(place, (yield* opened(place)).id, "run")
        expect(examples).toHaveLength(4)
        for (const example of examples) {
          const { id } = yield* opened(place)
          for (const code of example.split("// the next call")) expect(yield* asked(place, id, code), example).toMatchObject({ _tag: "Done" })
          yield* SessionClient.stop(place.root, id, id)
        }
      })))

  it("sweeps the lengths of a call, each lasting what it states", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const [first, ...others] = yield* examplesOf(place, id, "run")
        const sweep = others.find((example) => example.includes("holdsMs"))!
        expect(yield* asked(place, id, sweep), sweep).toMatchObject({ _tag: "Done" })
        const lasted = `swept.results.map(({ messages, status }) => {
  const at = (method: string) => messages.find((message) => message.method === method && message.direction === "sent")!
  return [status, at("BYE").leg, Math.round(at("BYE").at - at("ACK").at)]
})`
        expect(yield* valued(place, id, "", lasted)).toEqual([["pass", "B", 1], ["pass", "B", 5], ["pass", "B", 15]])
        const named = [first, ...others].join("\n").match(/\/\S+\.(?:md|ts)\b/g) ?? []
        expect(named.filter((file) => file.startsWith("/") && file.includes("basic-case/")).map((file) => fs.existsSync(file))).toEqual([true, true])
      })))

  it("have no audio where no lane is known to carry media, and a simulated lane says that it plays none", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        expect(yield* asked(place, id, `print(examples("audio"))`)).toMatchObject({ printed: expect.stringContaining("There is no example of audio.") })
        const talks = `import { answered } from "./cases.ts"\nconst mute = yield* run({ ...answered, planes: ["signalling", "media"] }, { lane: "simulated", audio: "all" })`
        expect(yield* valued(place, id, talks, "mute.notes")).toEqual([expect.stringMatching(/a simulated lane plays no audio/)])
      })))

  it("has both parties heard for as long as the call lasts, on a lane that carries media", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const [example, holding] = yield* examplesOf(place, id, "audio")
        expect(yield* asked(place, id, example!), example).toMatchObject({ _tag: "Done" })
        const heard = "spoken.results.map(({ heard, status }) => [status, spoken.notes.length, heard.map(({ listener, from, to }) => [listener, Math.round(to - from)])])"
        expect(yield* valued(place, id, "", heard)).toEqual([["pass", 0, [["B", 3], ["A", 3]]]])
        const kept = yield* valued(place, id, "", "spoken.results[0]?.bundle")
        expect(fs.readdirSync(`${kept}/media`).filter((file) => file.endsWith(".wav"))).toHaveLength(4)

        expect(yield* asked(place, id, holding!), holding).toMatchObject({ _tag: "Done" })
        const { heard: held, lasts }: { readonly heard: ReadonlyArray<Stretch>; readonly lasts: number } = yield* valued(
          place,
          id,
          "const [resumed] = paused.results",
          "({ heard: resumed!.heard, lasts: resumed!.messages.at(-1)!.at })"
        )
        for (const listener of ["A", "B"]) {
          const stretches = held.filter((one) => one.listener === listener)
          expect(stretches, listener).toHaveLength(2)
          expect(new Set(stretches.map(({ file }) => path.basename(file)))).toEqual(new Set([`heard-by-${listener}.wav`]))
          const { odd, seconds } = readAgainst(stretches)
          expect([odd, Math.abs(seconds - lasts) < 0.01], listener).toEqual([[], true])
        }
        const calls = /^\/\/ (\S+): telephone-events/m.exec(example!)?.[1]
        for (const file of ["hold-and-resume.ts", "telephone-events.ts", "early-media.ts"]) expect(fs.existsSync(`${calls}/${file}`), file).toBe(true)
      }), (lane) => lane.replace("media = false", "media = true")))
})
