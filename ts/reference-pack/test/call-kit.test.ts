/**
 * The call kit's called party has one source, the INVITE {@link dial} sends: a cell's document
 * names as its called party the URI its INVITE dials, as Request-URI and To, Bob where the call
 * dials no other.
 */
import { CallFlow } from "@sip/basic-case"
import type { CompiledCell } from "@sip/rig"
import { describe, expect, it } from "vitest"
import { CALLEE, cellOf, Descriptions, dial } from "../calls/shared/call.ts"

/** A cell of a call whose INVITE is dialled by `dialling`, nobody talking. */
const cellDialling = (dialling: (flow: CallFlow, descriptions: Descriptions) => void): CompiledCell.CompiledCell => {
  const flow = new CallFlow()
  const descriptions = new Descriptions()
  dialling(flow, descriptions)
  return cellOf({ title: "a dialled call", note: "the INVITE alone", flow, descriptions, talks: [] })
}

/** The called party a cell's document names, and the Request-URI and To of its INVITE. */
const calledOf = (cell: CompiledCell.CompiledCell) => {
  const invite = cell.document.flow.find((node) => node.op === "send" && node.msg.method === "INVITE")
  const msg = invite?.op === "send" ? invite.msg : undefined
  return {
    document: cell.document.identities.find((identity) => identity.name === "callee")?.observed,
    ruri: msg?.ruri,
    to: msg?.to
  }
}

describe("the call kit's called party", () => {
  it("is the one the INVITE dials, as the document's called party, the Request-URI and the To", () => {
    const callee = "sip:5550199@biloxi.example.com"
    const cell = cellDialling((flow, descriptions) => dial(flow, descriptions.of("caller", { version: 1, direction: "sendrecv" }), {}, callee))
    expect(calledOf(cell)).toEqual({ document: callee, ruri: { frozen: callee }, to: { frozen: callee } })
  })

  it("is Bob where the call dials no other", () => {
    const cell = cellDialling((flow, descriptions) => dial(flow, descriptions.of("caller", { version: 1, direction: "sendrecv" })))
    expect(calledOf(cell)).toEqual({ document: CALLEE, ruri: { frozen: CALLEE }, to: { frozen: CALLEE } })
  })
})
