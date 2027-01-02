/** One OPTIONS whose Content-Length states more bytes than it has: the system answers 400 (RFC 3261 §18.3). */
import { CallFlow, defineFlow } from "@sip/basic-case"

const CALLER = "sip:alice@atlanta.example.com"
const CALLEE = "sip:bob@biloxi.example.com"

const flow = new CallFlow()
const options = flow.send("A", {
  method: "OPTIONS",
  ruri: { frozen: CALLEE },
  from: { frozen: CALLER },
  to: { frozen: CALLEE }
}, { lines: { "Content-Length": 9 }, breaks: ["content-length", "content-type"] })
flow.expect("A", { status: 400, "cseq-method": "OPTIONS" }, { from: options })

export default [
  defineFlow({
    title: "content length past the body",
    caller: CALLER,
    callee: CALLEE,
    note: "an OPTIONS stating nine bytes of a body it does not have is answered 400 (RFC 3261 §18.3)"
  }, flow, { claims: { "call-records": { count: 0 } } })
]
