/** What a session reads of the audio of a party that took a codec the rig does not decode, on a lane judged by packets and on one judged by audio. */
import * as Effect from "effect/Effect"
import * as path from "node:path"
import { describe, expect, it } from "vitest"
import { skipping } from "./base-route.ts"
import { onReference, opened, valued } from "./session-harness.ts"

/** Both parties talk, Bob in G.729 (payload type 18, RFC 3551 section 4.5.6) and Alice in G.711. */
const MIXED = `
import { MediaCall } from "@sip/reference-pack/calls/shared/media/kit.ts"
const call = new MediaCall({ reinvites: "relayed" }, "sip:5550181@biloxi.example.com")
const { answered, acked } = call.connect()
call.says("A", answered).talk({ ms: 1000 })
call.says("B", acked).talk({ ms: 1000 })
call.hangUp(acked, 1300)
const cell: any = structuredClone(call.cell({ title: "two codecs", note: "two codecs" }))
for (const stream of cell.document.media.streams) if (stream.leg === "B") stream.payload_types[0].pt = 18
for (const name of Object.keys(cell.resources)) {
  cell.resources[name] = cell.resources[name]
    .replace("RTP/AVP 0", "RTP/AVP 0 18")
    .replace("a=rtpmap:0 PCMU/8000", "a=rtpmap:0 PCMU/8000\\r\\na=rtpmap:18 G729/8000\\r\\na=fmtp:18 annexb=no")
}
const done = yield* run(cell, { lane: "reference", audio: "all" })
const [mixed] = done.results`

const WHY = "50 packet(s) of payload type 18, which the rig does not decode"

describe.skipIf(skipping)("a party that took a codec the rig does not decode", () => {
  for (const [judge, tables, heard] of [
    ["packets", "", [{ listener: "A", lacks: WHY }]],
    ["audio", `\n[media]\njudged_by = "audio"\n`, []]
  ] as const) {
    it(`has no file and the reason, judged by ${judge}, and the other party has its own`, () =>
      onReference((place) =>
        Effect.gen(function*() {
          const { id } = yield* opened(place)
          const read: { readonly audio: ReadonlyArray<{ readonly file?: string }>; readonly heard: ReadonlyArray<unknown> } = yield* valued(
            place,
            id,
            MIXED,
            `({ audio: mixed!.audio, heard: mixed!.heard.filter(({ listener }) => listener === "A").map(({ file, lacks, listener }) => ({ listener, file, lacks })) })`
          )
          expect(read.audio.map((one) => ({ ...one, ...(one.file === undefined ? {} : { file: path.basename(one.file) }) }))).toEqual([
            { listener: "A", lacks: [WHY] },
            { listener: "B", file: "heard-by-B.wav", lacks: [] }
          ])
          expect(read.heard).toEqual(heard)
        }), (lane) => `${lane.replace("media = false", "media = true")}${tables}`))
  }
})
