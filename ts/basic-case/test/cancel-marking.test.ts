/** A CANCEL is of its INVITE's transaction, never within a dialog (RFC 3261 §9.1, §12.2): neither it nor its answer is marked `in_dialog`. */
import { expect, it } from "vitest"
import { CallFlow, sip } from "../src/index.js"

it("marks no CANCEL and no answer to one within the dialog of a call that is up", () => {
  const flow = new CallFlow()
  flow.send("A", { method: "INVITE" })
  flow.expect("A", { status: 200, "cseq-method": "INVITE" })
  flow.send("A", { method: "ACK" })
  flow.sendRaw("A", { method: "INVITE" }, () => sip`x`)
  flow.expect("A", { status: 180, "cseq-method": "INVITE" })
  flow.sendRaw("A", { method: "CANCEL" }, () => sip`x`)
  flow.expect("A", { status: 200, "cseq-method": "CANCEL" })
  flow.expect("A", { status: 487, "cseq-method": "INVITE" })
  expect(flow.steps.map((step) => step.in_dialog === true)).toEqual([false, false, true, true, true, false, false, true])
})
