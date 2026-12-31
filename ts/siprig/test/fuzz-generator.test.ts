/** What a fuzz run draws among on a lane whose file says which calls its system can pass. */
import { describe, expect, it } from "vitest"
import { FuzzGenerator } from "../src/fuzz-generator.ts"

describe("the words a run draws among", () => {
  it.each([
    ["", "end!=keepalive-unanswered"],
    ["talk=short", "end!=keepalive-unanswered,talk=short"],
    ["end!=ack-withheld", "end!=keepalive-unanswered,end!=ack-withheld"],
    ["end=keepalive-unanswered|caller-bye", "end=keepalive-unanswered|caller-bye"]
  ])("%s: what the lane leaves out stays out unless the run keeps values of the same dimension", (asked, drawn) => {
    expect(FuzzGenerator.cellsOf("end!=keepalive-unanswered", asked)).toBe(drawn)
  })
})
