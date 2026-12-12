/**
 * The delta a header row states and the message it rode, as a per-system
 * header-delta file declares them.
 */
import { describe, expect, it } from "vitest"
import type * as Confrontation from "../src/confrontation.js"
import { keyOf, kindOf, messageOf } from "../src/header-delta.js"

describe("kindOf", () => {
  it("reads the delta off which side carries the header and whether it reached the system", () => {
    expect(kindOf({ captured: ["a"], replayed: [], inbound: true })).toEqual("lost")
    expect(kindOf({ captured: [], replayed: ["a"], inbound: true })).toEqual("relayed-onward")
    expect(kindOf({ captured: ["a"], replayed: [], inbound: false })).toEqual("moved")
    expect(kindOf({ captured: [], replayed: ["a"], inbound: false })).toEqual("moved")
    expect(kindOf({ captured: ["a"], replayed: ["b"], inbound: false })).toEqual("rewritten")
    expect(kindOf({ captured: [], replayed: [], inbound: true })).toBeUndefined()
  })
})

describe("messageOf", () => {
  it("names the initial INVITE apart from a re-INVITE, a request by its method, a response by its class", () => {
    expect(messageOf("initial-invite")).toEqual("initial INVITE")
    expect(messageOf("request:INVITE:in-dialog")).toEqual("re-INVITE")
    expect(messageOf("request:BYE:in-dialog")).toEqual("BYE")
    expect(messageOf("request:CANCEL")).toEqual("CANCEL")
    expect(messageOf("response:404:INVITE")).toEqual("4xx to INVITE")
    expect(messageOf("response:200:BYE")).toEqual("2xx to BYE")
    expect(messageOf("")).toBeUndefined()
  })
})

describe("keyOf", () => {
  const row = (over: Partial<Confrontation.ConfrontationRecord>): Confrontation.ConfrontationRecord => ({
    lane: "fake",
    capture: "c",
    case: "c1",
    run: 0,
    step: "s9",
    kind: "header",
    signature: "header:x-route-tag:response:486:INVITE",
    name: "X-Route-Tag",
    scope: "response:486:INVITE",
    captured: ["a1"],
    replayed: [],
    inbound: true,
    added: [],
    removed: [],
    class: "unlisted",
    rule: "",
    ticket: "",
    ...over
  })

  it("keys a header row by its canonical name, message and delta", () => {
    expect(keyOf(row({}))).toEqual("x-route-tag|4xx to INVITE|lost")
    expect(keyOf(row({ signature: "header:from:request:BYE:in-dialog", name: "f", scope: "request:BYE:in-dialog", replayed: ["b"] })))
      .toEqual("from|BYE|rewritten")
  })

  it("keys no row of another kind", () => {
    expect(keyOf(row({ kind: "body", signature: "body:application/sdp:initial-invite" }))).toBeUndefined()
  })
})
