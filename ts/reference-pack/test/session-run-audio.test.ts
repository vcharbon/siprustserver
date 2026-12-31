/** The audio that a run of a session keeps of its cases, by the level it is asked at. */
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import { describe, expect, it } from "vitest"
import { skipping } from "./base-route.ts"
import { onReference, opened, valued } from "./session-harness.ts"

/** Two calls in which both parties talk, the case of the second stating that nobody hears Alice, run so that the audio of a failing one is kept. */
const TWO = `
import { MediaCall } from "@sip/reference-pack/calls/shared/media/kit.ts"
const talked = (number: string, title: string, heard: "all" | "nothing") => {
  const call = new MediaCall({ reinvites: "relayed" }, \`sip:\${number}@biloxi.example.com\`)
  const { answered, acked } = call.connect()
  call.says("A", answered).talk({ ms: 600, heard })
  call.says("B", acked).talk({ ms: 600 })
  call.hangUp(acked, 900)
  return call.cell({ title, note: title })
}
const done = yield* run([talked("5550191", "good", "all"), talked("5550192", "bad", "nothing")], { lane: "reference", audio: "failing" })`

interface Ended {
  readonly status: string
  readonly bundle: string
  readonly files: ReadonlyArray<string | null>
}

describe.skipIf(skipping)("a run asked to keep the audio of what fails", () => {
  it("removes that of a case that passes, and no result names a file that is gone", () =>
    onReference((place) =>
      Effect.gen(function*() {
        const { id } = yield* opened(place)
        const ended: ReadonlyArray<Ended> = yield* valued(
          place,
          id,
          TWO,
          "done.results.map(({ bundle, heard, status }) => ({ bundle, status, files: heard.map(({ file }) => file ?? null) }))"
        )
        expect(ended.map(({ status }) => status)).toEqual(["pass", "failure"])
        const [good, bad] = ended.map(({ bundle }) => (fs.existsSync(`${bundle}/media`) ? fs.readdirSync(`${bundle}/media`).sort() : []))
        expect(good).toEqual([])
        expect(ended[0]!.files).toEqual([null, null])
        expect(bad).toEqual(["heard-by-A.wav", "heard-by-B.wav", "stream-0.wav", "stream-1.wav"])
        expect(ended[1]!.files.every((file) => file !== null && fs.existsSync(file))).toBe(true)
      }), (lane) => lane.replace("media = false", "media = true")))
})
