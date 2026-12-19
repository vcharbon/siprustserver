/**
 * A lane's `[media]` table: the model its shape-mode media is judged by,
 * packets by default or audio through a playout buffer; refused on a lane
 * playing no media through its target, the simulated lane stating none among
 * them, held on a declared simulated lane whose target carries media, and a
 * playout depth refused where the media is not judged by audio.
 */
import * as Result from "effect/Result"
import { describe, expect, it } from "vitest"
import * as Lane from "../src/lane.js"
import * as LaneView from "../src/lane-view.js"

/** A standing hosted lane whose element carries media where `media` holds, `tail` after its tables. */
const HOSTED = (tail: string, media = true): string =>
  `schema = "lane.v1"\nclock = "real"\n[sip]\nlifecycle = "standing"\n` +
  `[[target.chain]]\nname = "b2bua"\ncaller_side = "192.0.2.10:5060"\ncalled_side = "192.0.2.11:5060"\nmedia = ${media}\ncall_id = "replaced"\n` +
  `[target.caller]\nhost = "192.0.2.1"\n[target.called]\nhost = "192.0.2.2"\n` +
  `[backend]\nmode = "none"\n[backend.http_budget]\nnew_call_ms = 200\nfollow_up_ms = 300\ntransit_ms = 1\n${tail}`

const FILE = "lanes/one.toml"

const reasonOf = (text: string): string | undefined => {
  const result = Lane.parse(FILE, text)
  return Result.isFailure(result) ? result.failure.reason : undefined
}

/** The hosted lane's view of `text`: its media judged by audio, where it is. */
const byAudioOf = (text: string) => {
  const lane = Lane.parse(FILE, text)
  if (Result.isFailure(lane)) throw new Error(lane.failure.reason)
  const loaded = { id: "one", file: FILE, lane: lane.success, parts: new Map(), operations: new Map(), capabilities: new Set<string>() }
  const view = LaneView.hostedOf(loaded, "simulated")
  if (Result.isFailure(view)) throw new Error(view.failure.reason)
  return view.success.byAudio
}

describe("a lane's [media] table", () => {
  it("judges by packets where the lane states no table, or states packets", () => {
    expect(byAudioOf(HOSTED(""))).toBeUndefined()
    expect(byAudioOf(HOSTED(`[media]\njudged_by = "packets"\n`))).toBeUndefined()
  })

  it("judges by audio, through the playout depth it states, or the receiver's own", () => {
    expect(byAudioOf(HOSTED(`[media]\njudged_by = "audio"\n`))).toEqual({ judged_by: "audio" })
    expect(byAudioOf(HOSTED(`[media]\njudged_by = "audio"\nplayout_depth_ms = 120\n`))).toEqual({ judged_by: "audio", playout_depth_ms: 120 })
  })

  it("is refused on a lane whose target carries no media, and on a simulated lane stating no target", () => {
    expect(reasonOf(HOSTED(`[media]\njudged_by = "audio"\n`, false))).toMatch(/^media: the lane plays no media through a target/)
    expect(reasonOf(`schema = "lane.v1"\nclock = "simulated"\n[media]\njudged_by = "audio"\n`)).toMatch(/^media: /)
  })

  it("holds on a declared simulated lane whose target carries media, its view judging by audio", () => {
    const text = `schema = "lane.v1"\nclock = "simulated"\n` +
      `[[target.chain]]\nname = "b2bua"\ncaller_side = "192.0.2.10:5060"\ncalled_side = "192.0.2.11:5060"\nmedia = true\ncall_id = "replaced"\n` +
      `[target.caller]\nhost = "192.0.2.1"\n[target.called]\nhost = "192.0.2.2"\n[media]\njudged_by = "audio"\n`
    const lane = Lane.parse(FILE, text)
    if (Result.isFailure(lane)) throw new Error(lane.failure.reason)
    const loaded = { id: "one", file: FILE, lane: lane.success, parts: new Map(), operations: new Map(), capabilities: new Set<string>() }
    const view = LaneView.declaredOf(loaded)
    if (Result.isFailure(view)) throw new Error(view.failure.reason)
    expect(view.success.byAudio).toEqual({ judged_by: "audio" })
  })

  it("refuses a playout depth where the media is not judged by audio, and a model or a depth it does not name", () => {
    expect(reasonOf(HOSTED(`[media]\nplayout_depth_ms = 120\n`))).toMatch(/^media\.playout_depth_ms: a playout buffer is the audio model's/)
    expect(reasonOf(HOSTED(`[media]\njudged_by = "packets"\nplayout_depth_ms = 120\n`))).toMatch(/^media\.playout_depth_ms: /)
    expect(reasonOf(HOSTED(`[media]\njudged_by = "ears"\n`))).toMatch(/media\.judged_by/)
    expect(reasonOf(HOSTED(`[media]\njudged_by = "audio"\nplayout_depth_ms = 0\n`))).toMatch(/media\.playout_depth_ms/)
    expect(reasonOf(HOSTED(`[media]\nlistened_by = "audio"\n`))).toMatch(/media\.listened_by/)
  })
})
