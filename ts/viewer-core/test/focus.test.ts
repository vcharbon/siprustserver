import { describe, expect, it } from "vitest"
import { focusCalls, focusedEventIds } from "../src/layout/focus.ts"
import { isMessageEvent, type LadderLayout, type MessageEvent } from "../src/layout/model.ts"
import { buildScenarioLayout } from "../src/layout/scenario.ts"
import { buildRecordingLayout } from "../src/recording/layout.ts"
import { parseRecording } from "../src/recording/parse.ts"
import { ladderToText } from "../src/text/ladder-text.ts"
import { document, expectRequest, expectResponse, send, twoCalls } from "./documents.ts"

const messages = (layout: LadderLayout): readonly MessageEvent[] => layout.events.filter(isMessageEvent)
const byId = (layout: LadderLayout, id: string): MessageEvent => messages(layout).find((event) => event.id === id)!
const rowY = (layout: LadderLayout, row: number): number =>
  layout.options.headerHeight + row * layout.options.rowHeight + layout.options.rowHeight / 2

describe("focusCalls on interleaved calls", () => {
  const whole = buildScenarioLayout(document([
    send("s1", "A", "INVITE"),
    send("s2", "C", "INVITE"),
    expectRequest("s3", "B", "INVITE"),
    expectRequest("s4", "D", "INVITE"),
    expectResponse("s5", "A", 486, "Busy Here")
  ], twoCalls))

  it("returns the layout itself for an empty focus or one naming no call", () => {
    expect(focusCalls(whole, [])).toBe(whole)
    expect(focusCalls(whole, ["nope"])).toBe(whole)
  })

  it("keeps the focused call's messages on consecutive rows, in order", () => {
    const focused = focusCalls(whole, ["c1"])
    expect(messages(focused).map((event) => [event.id, event.row, event.y])).toEqual([
      ["s1", 0, rowY(whole, 0)],
      ["s3", 1, rowY(whole, 1)],
      ["s5", 2, rowY(whole, 2)]
    ])
    expect(focused.rowCount).toBe(3)
    expect(focused.height).toBe(whole.height - 2 * whole.options.rowHeight)
  })

  it("drops the other call's lifelines and closes the gap", () => {
    const focused = focusCalls(whole, ["c1"])
    expect(whole.lifelines.map((lifeline) => lifeline.id)).toEqual(["uac1", "uac2", "__sut__", "uas1", "uas2"])
    expect(focused.lifelines.map((lifeline) => [lifeline.id, lifeline.index, lifeline.x])).toEqual([
      ["uac1", 0, whole.lifelines[0]!.x],
      ["__sut__", 1, whole.lifelines[1]!.x],
      ["uas1", 2, whole.lifelines[2]!.x]
    ])
    const s3 = byId(focused, "s3")
    expect([s3.x1, s3.x2]).toEqual([whole.lifelines[1]!.x, whole.lifelines[2]!.x])
    expect(focused.frames.root!.lifelineX).toEqual({
      uac1: whole.lifelines[0]!.x,
      __sut__: whole.lifelines[1]!.x,
      uas1: whole.lifelines[2]!.x
    })
    expect(focused.width).toBe(whole.width - 2 * whole.options.laneWidth)
  })

  it("keeps every call in the strip", () => {
    expect(focusCalls(whole, ["c2"]).calls.map((call) => call.id)).toEqual(["c1", "c2"])
  })

  it("keeps a lifeline of a focused call that no message touches", () => {
    const silent = buildScenarioLayout(document([send("s1", "A", "INVITE"), send("s2", "C", "INVITE")], twoCalls))
    expect(focusCalls(silent, ["c1"]).lifelines.map((lifeline) => lifeline.id)).toEqual(["uac1", "__sut__", "uas1"])
  })

  it("names the kept events, or none where the focus keeps everything", () => {
    expect(focusedEventIds(whole, ["c2"])).toEqual(new Set(["s2", "s4"]))
    expect(focusedEventIds(whole, [])).toBeUndefined()
  })

  it("shows both calls when both are focused", () => {
    expect(messages(focusCalls(whole, ["c1", "c2"])).map((event) => event.id)).toEqual(messages(whole).map((event) => event.id))
  })
})

describe("focusCalls on blocks", () => {
  const whole = buildScenarioLayout(document([
    send("s1", "A", "INVITE"),
    send("s2", "C", "INVITE"),
    {
      id: "a1",
      op: "alt",
      branches: [
        { name: "answered", steps: [expectResponse("s3", "A", 200, "OK"), expectResponse("s4", "C", 200, "OK")] },
        { name: "busy", steps: [expectResponse("s5", "C", 486, "Busy Here")] }
      ]
    },
    {
      id: "u1",
      op: "unordered",
      steps: [expectRequest("s6", "B", "BYE"), expectRequest("s7", "D", "BYE")]
    },
    { id: "u2", op: "unordered", steps: [expectRequest("s8", "D", "ACK")] },
    send("s9", "A", "BYE")
  ], twoCalls))
  const focused = focusCalls(whole, ["c1"])
  const block = (layout: LadderLayout, id: string) => layout.blocks.find((entry) => entry.id === id)

  it("keeps the alt's heading, separator and rejoin rows; drops the rows of the other call", () => {
    const alt = block(focused, "a1")!
    expect([alt.rowStart, alt.rowEnd]).toEqual([1, 7])
    expect([alt.y0, alt.y1]).toEqual([rowY(whole, 1) - 23, rowY(whole, 6) + 23])
    expect(alt.rejoinY).toBe(rowY(whole, 6))
    const [answered, busy] = alt.branches
    expect([answered!.rowStart, answered!.rowEnd, answered!.rowCount, answered!.headingY]).toEqual([2, 4, 1, rowY(whole, 2)])
    expect([busy!.rowStart, busy!.rowEnd, busy!.rowCount, busy!.separatorY]).toEqual([5, 6, 0, rowY(whole, 4)])
    expect(answered!.y1).toBe(rowY(whole, 3) + 23)
    expect(byId(focused, "s3").row).toBe(3)
  })

  it("ends a block on its last kept row when its last row is dropped", () => {
    const group = block(focused, "u1")!
    expect([group.rowStart, group.rowEnd, group.y1]).toEqual([7, 8, rowY(whole, 7) + 23])
    expect(byId(focused, "s9").row).toBe(8)
  })

  it("spans every block and section over the kept lifelines only", () => {
    const first = focused.lifelines[0]!.x
    const last = focused.lifelines[focused.lifelines.length - 1]!.x
    expect(last).toBeLessThan(whole.lifelines[whole.lifelines.length - 1]!.x)
    const alt = block(focused, "a1")!
    expect([alt.x0, alt.x1]).toEqual([first, last])
    expect(alt.branches.map((section) => [section.x0, section.x1])).toEqual([[first, last], [first, last]])
    expect([block(focused, "u1")!.x0, block(focused, "u1")!.x1]).toEqual([first, last])
  })

  it("drops a group left with no row", () => {
    expect(block(whole, "u2")).toBeDefined()
    expect(block(focused, "u2")).toBeUndefined()
  })

  it("leaves event ids untouched", () => {
    expect(messages(focused).map((event) => event.id)).toEqual(["s1", "s3", "s6", "s9"])
  })
})

describe("focused copy as text", () => {
  const legOf = (seq: number, dir: "out" | "in", atUs: number, method: string) =>
    JSON.stringify({ seq, dir, at_us: atUs, msg: { method } })
  const recording = parseRecording({
    A: legOf(1, "out", 0, "INVITE"),
    B: legOf(1, "in", 3000, "INVITE"),
    C: legOf(1, "out", 1000, "INVITE"),
    D: legOf(1, "in", 2000, "INVITE")
  })
  const whole = buildRecordingLayout(recording, { document: document([], twoCalls) })
  const focused = focusCalls(whole, ["c2"])

  it("keeps each line's index and time offset from the whole ladder", () => {
    const text = ladderToText(whole, new Set(focused.events.map((event) => event.id)))
    expect(text).toContain("ladder (2 events;")
    expect(text).toMatch(/m1 \+0\.001000 uac2 -> SUT \| INVITE/)
    expect(text).toMatch(/m2 \+0\.002000 SUT -> uas2 \| INVITE/)
    expect(text).not.toContain("uac1")
  })
})
