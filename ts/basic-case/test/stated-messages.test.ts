/**
 * What the builder makes of a message its author states: the bytes of a raw datagram, the
 * deviations and violations of the document, and the document of a flow that calls nobody.
 */
import { CompiledCell } from "@sip/rig"
import { describe, expect, it } from "vitest"
import { bytes, CallFlow, defineFlow, sip } from "../src/index.js"

const CALL = { title: "a call", caller: "sip:alice@atlanta.example.com", callee: "sip:bob@biloxi.example.com", note: "a note" }

const text = (datagram: Uint8Array): string => new TextDecoder("utf-8", { fatal: true }).decode(datagram)

describe("a sip template", () => {
  it("ends each of its lines with CRLF", () => {
    expect(text(sip`BYE sip:a SIP/2.0
é

`)).toBe("BYE sip:a SIP/2.0\r\né\r\n\r\n")
  })

  it("sends a backslash as the page shows it, but the one that keeps a backtick or a `${` in the text", () => {
    expect(text(sip`"\\\"" \d \r \u \`x\` C:\x`)).toBe(String.raw`"\\\"" \d \r \u ` + "`x` C:\\x")
  })

  it("opens no variable where the author's texts only meet", () => {
    expect(text(sip`$${"{leg:A.call-id}"} ${"$"}{leg:A.call-id} ${bytes(0x24)}${"{x}"} ${bytes(0x24, 0x7b)}x}`))
      .toBe("${$}{leg:A.call-id} ${$}{leg:A.call-id} ${$}{x} ${$}{x}")
  })

  it("puts in bytes, a text's and a lone line end's, as they are", () => {
    expect([...sip`a${bytes(0, 0xff, 10)}b${"\n"}${7}`]).toEqual([0x61, 0, 0xff, 10, 0x62, 10, 0x37])
  })

  it("tells the run's variables from a `${` the author writes", () => {
    const flow = new CallFlow()
    const written = sip`\${x} $${flow.leg("A").callId} ${"${leg:A.call-id}"} ${flow.step("s1").header("To")}`
    expect(text(written)).toBe("${$}{x} $${leg:A.call-id} ${$}{leg:A.call-id} ${step:s1.header.To}")
  })
})

describe("a flow with messages its author states", () => {
  it("carries each as a deviation of its own step, the rules it breaks charged to its party", () => {
    const flow = new CallFlow()
    const a = flow.leg("A")
    flow.send("A", { method: "OPTIONS" }, {
      lines: (own) => ({ "start-line": "OPTIONS sip:a SIP/3.0", Via: [`SIP/2.0/UDP ${a.address};branch=${own.branch}`, "SIP/2.0/UDP b"], "Content-Length": 9 }),
      omit: ["Max-Forwards"],
      breaks: ["max-forwards"]
    })
    const raw = flow.sendRaw("B", { status: 200, "cseq-method": "OPTIONS" }, (own) => sip`${own.branch}${own.bodyLength}${own.laneHeaders}`, { breaks: ["branch-prefix"] })
    flow.send("A", { method: "OPTIONS" })
    const { document, resources } = defineFlow(CALL, flow)
    expect(document.deviations).toEqual([
      {
        id: "d1",
        kind: "stated-lines",
        step: "s1",
        lines: [
          { name: "start-line", value: "OPTIONS sip:a SIP/3.0" },
          { name: "Via", value: "SIP/2.0/UDP ${leg:A.local-hostport};branch=${step:s1.via-branch}" },
          { name: "Via", value: "SIP/2.0/UDP b" },
          { name: "Content-Length", value: "9" }
        ],
        omit: ["Max-Forwards"]
      },
      { id: "d2", kind: "raw-message", step: raw, ref: "resources/s2.sip" }
    ])
    expect(text(resources["resources/s2.sip"] as Uint8Array)).toBe("${step:s2.via-branch}${step:s2.body-length}${step:s2.lane-headers}")
    expect(document.rfc_violations).toEqual([
      { rule: "max-forwards", step: "s1", emitter: "caller" },
      { rule: "branch-prefix", step: "s2", emitter: "callee" }
    ])
  })

  it("is refused as a cell without the datagram it names", () => {
    const flow = new CallFlow()
    flow.sendRaw("A", { method: "BYE" }, () => sip`x`)
    const cell = defineFlow(CALL, flow)
    expect(CompiledCell.meaningOf(cell)).toBeUndefined()
    expect(CompiledCell.meaningOf({ ...cell, resources: {} })).toContain("resources/s1.sip")
  })

  it("places no call where the called party has no step, and states its silence last", () => {
    const flow = new CallFlow()
    flow.send("A", { method: "OPTIONS" })
    flow.silence(500)
    const { document } = defineFlow(CALL, flow)
    expect([document.calls, document.legs.map((leg) => leg.id), document.postconditions?.silent_ms]).toEqual([[], ["A"], 500])
    expect(() => flow.send("A", { method: "OPTIONS" })).toThrow("silence")
  })
})
