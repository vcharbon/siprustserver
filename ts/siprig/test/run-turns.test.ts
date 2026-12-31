/** How many calls of a run ring or are up, which runs are told that their calls go one after another, or wait for a number that a failed call keeps. */
import { CallFlow, defineBasicCase, defineFlow } from "@sip/basic-case"
import * as Effect from "effect/Effect"
import { describe, expect, it } from "vitest"
import { RunNumbers } from "../src/run-numbers.ts"
import { followed } from "../src/run-progress.ts"
import { dialOf, inTurnOf } from "../src/run-turns.ts"

/** A line of a run whose next call waits for its number. */
const WAITS = /a failed call keeps its number for 32 s, so the next one to 5550101 may wait until \d\d:\d\d:\d\dZ$/

const PARTIES = { caller: "sip:alice@atlanta.example.com", callee: "sip:5550101@biloxi.example.com" }

/** The dial of a case of its own to `number`. */
const dialling = (number: string) =>
  dialOf(defineBasicCase({ title: "one", shape: "basic_call", ...PARTIES, callee: `sip:${number}@biloxi.example.com`, final: [] }).document)

describe("the calls of a run that go one after another", () => {
  const [one, other, again] = [dialling("5550101"), dialling("5550102"), dialling("5550101")]

  it("are those of several cases that dial one number, or of one case that runs several times", () => {
    expect(inTurnOf(4, [one, other, again])).toMatch(/^the calls to 5550101 go one after another.*give each case its own/)
    expect(inTurnOf(4, [other, one, one, one])).toMatch(/^the 3 calls of one case go one after another/)
  })

  it("are none where each dials its own, where a number is unknown, or where the run takes one at a time", () => {
    const flow = new CallFlow()
    flow.send("A", { method: "OPTIONS", ruri: { frozen: PARTIES.callee } })
    const unknown = dialOf(defineFlow({ title: "none", ...PARTIES, note: "no call" }, flow).document)
    expect(inTurnOf(4, [one, other, unknown, unknown])).toBeUndefined()
    expect(inTurnOf(1, [one, one, again])).toBeUndefined()
  })
})

describe("the progress of a run", () => {
  it("counts the calls that ring and those that are up, and leaves out a state that no call is in", async () => {
    const said: Array<string> = []
    const { begins, hears } = followed("lab", { concurrency: 3, dials: new Map(), numbers: new RunNumbers() }, (line) => Effect.sync(() => void said.push(line)))
    await Effect.runPromise(begins(["a", "b", "c"]))
    for (const cell of ["a", "b", "c"]) hears.stands(`/specs/${cell}.json`, "ringing")
    hears.stands("/specs/a.json", "up")
    hears.stands("/specs/b.json", "over")
    hears.stands("/specs/c.json", "up")
    hears.ended("/specs/a.json")
    hears.stands("/specs/a.json", "up")
    hears.ended("/specs/c.json")
    expect(said).toEqual([
      "0 of 3 cases over on lab",
      "0 of 3 cases over on lab, 1 ringing",
      "0 of 3 cases over on lab, 2 ringing",
      "0 of 3 cases over on lab, 3 ringing",
      "0 of 3 cases over on lab, 2 ringing, 1 up",
      "0 of 3 cases over on lab, 1 ringing, 1 up",
      "0 of 3 cases over on lab, 2 up",
      "1 of 3 cases over on lab, 1 up",
      "1 of 3 cases over on lab, 1 up",
      "2 of 3 cases over on lab"
    ])
  })
})

describe("a number that a failed call keeps", () => {
  const numbers = new RunNumbers()
  /** The run of `cells`, each dialling its number, and what it said. */
  const run = (cells: Readonly<Record<string, string>>) => {
    const said: Array<string> = []
    let resolve = () => {}
    const waits = new Promise<void>((done) => void (resolve = done))
    const dials = new Map(Object.entries(cells).map(([id, number]) => [id, dialling(number)]))
    const follow = followed("lab", { concurrency: 1, dials, numbers }, (line) =>
      Effect.sync(() => {
        said.push(line)
        if (WAITS.test(line)) resolve()
      }))
    return { ...follow, said, waits, begun: Effect.runPromise(follow.begins([...dials.keys()])) }
  }

  it("is waited for by the next call to it, in its run or in a later one, and by no other call", async () => {
    const first = run({ a: "5550101", b: "5550102", c: "5550101" })
    await first.begun
    first.hears.ended("/specs/a.json")
    expect(first.said.at(-1)).toBe("1 of 3 cases over on lab")
    first.hears.failed("/specs/a.json")
    await first.waits
    expect(first.said.at(-1)).toMatch(WAITS)
    expect(first.notes()).toEqual([expect.stringMatching(/^a failed call keeps its number for 32 s: a call to 5550101 may have waited/)])

    const later = run({ a: "5550101" })
    await later.begun
    expect(later.said).toEqual([expect.stringMatching(WAITS)])
    const elsewhere = run({ a: "5550102" })
    await elsewhere.begun
    expect([elsewhere.said, elsewhere.notes()]).toEqual([["0 of 1 cases over on lab"], []])
    numbers.clear()
    const restood = run({ a: "5550101" })
    await restood.begun
    expect(restood.notes()).toEqual([])
  })
})
