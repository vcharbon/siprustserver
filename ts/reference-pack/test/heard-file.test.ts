/** What a file of a party's audio is held to: the talk it was sent, but for what a listener may miss. */
import { describe, expect, it } from "vitest"
import { readAgainst, type Talk } from "./heard-file.ts"

/** A call of 4.5 s, held from the first stretch to the second. */
const SECONDS = 4.5
const TALK: ReadonlyArray<Talk> = [{ from: 0.096, to: 1.216, sent: 1.14 }, { from: 3.321, to: 4.299, sent: 1 }]
/** That talk as its file has it: each stretch begun with its first packet, and its last one whole. */
const SOUNDS: ReadonlyArray<readonly [from: number, to: number]> = [[0.096, 1.236], [3.321, 4.321]]

/** A WAV file of `SECONDS` at 8 kHz that sounds over each of `sounds`, in seconds, and is silent between them. */
const file = (sounds: ReadonlyArray<readonly [from: number, to: number]>): Buffer => {
  const wav = Buffer.alloc(44 + SECONDS * 8000 * 2)
  for (const [from, to] of sounds) {
    for (let n = Math.round(from * 8000); n < Math.round(to * 8000); n++) wav.writeInt16LE(1000, 44 + n * 2)
  }
  return wav
}

const oddIn = (sounds: ReadonlyArray<readonly [from: number, to: number]>) => readAgainst(file(sounds), TALK).odd

describe("the file of what a party heard", () => {
  it("holds the talk to the end of its last packet, 20 ms past the instant that one arrived", () => {
    expect(readAgainst(file(SOUNDS), TALK)).toEqual({ seconds: SECONDS, missed: 0, odd: [] })
  })

  it("may lack up to 200 ms of the talk, as a listener may", () => {
    expect(oddIn([SOUNDS[0]!, [3.321, 3.6], [3.78, 4.321]])).toEqual([])
  })

  it("is wrong where 500 ms of the talk are silent", () => {
    expect(oddIn([SOUNDS[0]!, [3.321, 3.5], [4.0, 4.321]]).length).toBeGreaterThanOrEqual(24)
  })

  it("is wrong where 300 ms are silent at an end of the talk, and may lack 100 ms there", () => {
    const late = [TALK[0]!, { ...TALK[1]!, from: 3.621 }]
    expect(readAgainst(file([SOUNDS[0]!, [3.621, 4.321]]), late)).toEqual({ seconds: SECONDS, missed: expect.closeTo(0.3, 1), odd: [] })
    expect(readAgainst(file([SOUNDS[0]!, [3.421, 4.321]]), [TALK[0]!, { ...TALK[1]!, from: 3.421 }]).missed).toBe(0)
  })

  it("is wrong where the party hears nothing, or the other's talk while the call is held", () => {
    expect(oddIn([])).not.toEqual([])
    expect(oddIn([[0.096, 4.321]])).not.toEqual([])
  })
})
