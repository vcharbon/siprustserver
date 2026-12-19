import { buildRecordingLayout, parseRecording, type PivotV3 } from "@sip/viewer-core"
import { describe, expect, it } from "vitest"
import { focusHides, focusOwner, toggledFocus } from "../src/components/call-focus.ts"

const calls = ["c1", "c2"]
const doc = {
  identities: calls.map((id) => ({ name: `${id}-called`, kind: "site", observed: "+15550100004" })),
  calls: calls.map((id) => ({
    id,
    caller_leg: `${id}-A`,
    attempts: [{ branch: 0, position: 0, leg: `${id}-B`, callee: { identity: `${id}-called` } }]
  })),
  endpoints: [{ id: "ep0", observed: "192.0.2.1:5060", side: "peer", binding: "dedicated" }],
  actors: calls.flatMap((id) => [
    { id: `${id}-uac`, kind: "uac", endpoint: "ep0" },
    { id: `${id}-uas`, kind: "uas", endpoint: "ep0" }
  ]),
  legs: calls.flatMap((id) => [
    { id: `${id}-A`, actor: `${id}-uac`, dir: "out" },
    { id: `${id}-B`, actor: `${id}-uas`, dir: "in" }
  ]),
  flow: []
} as unknown as PivotV3
const invite = (atUs: number): string => JSON.stringify({ seq: 1, dir: "out", at_us: atUs, msg: { method: "INVITE" } })
const layout = buildRecordingLayout(parseRecording({ "c1-A": invite(0), "c2-A": invite(1000) }), { document: doc })
const idOf = (leg: string): string => layout.events.find((event) => event.kind === "message" && event.legId === leg)!.id

describe("call focus state", () => {
  it("toggles a call in and out, and empties on undefined", () => {
    const one = toggledFocus(new Set(), "c1")
    expect([...one]).toEqual(["c1"])
    expect([...toggledFocus(one, "c2")]).toEqual(["c1", "c2"])
    expect([...toggledFocus(one, "c1")]).toEqual([])
    expect([...toggledFocus(one, undefined)]).toEqual([])
  })

  it("hides a selection only when the focus drops its message", () => {
    expect(focusHides(layout, new Set(["c2"]), idOf("c1-A"))).toBe(true)
    expect(focusHides(layout, new Set(["c1"]), idOf("c1-A"))).toBe(false)
    expect(focusHides(layout, new Set(), idOf("c1-A"))).toBe(false)
    expect(focusHides(layout, new Set(["c2"]), undefined)).toBe(false)
    expect(focusHides(layout, new Set(["c2"]), "not-an-event")).toBe(false)
  })

  it("ties a focus to the document's title and calls", () => {
    expect(focusOwner(layout)).toBe(focusOwner(buildRecordingLayout(parseRecording({}), { document: doc })))
    expect(focusOwner(layout)).not.toBe(focusOwner({ ...layout, title: "another" }))
    expect(focusOwner(layout)).not.toBe(focusOwner({ ...layout, calls: layout.calls.slice(1) }))
  })
})
